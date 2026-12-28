#include "http.h"
#include "server.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

const char *http_reason_phrase(int status) {
    switch (status) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 408: return "Request Timeout";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 417: return "Expectation Failed";
    case 431: return "Request Header Fields Too Large";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 503: return "Service Unavailable";
    case 505: return "HTTP Version Not Supported";
    default:  return "Error";
    }
}

/*
 * Format current UTC time as IMF-fixdate (RFC 9110 Section 5.6.7).
 * Uses fixed English tables so process locale cannot corrupt HTTP dates.
 */
bool http_format_date(char *buf, size_t buf_size) {
    static const char *const wdays[7] = {
        "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"
    };
    static const char *const months[12] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };

    time_t now = time(NULL);
    if (now == (time_t)-1) {
        return false;
    }
    struct tm gmt;
    if (gmtime_r(&now, &gmt) == NULL) {
        return false;
    }
    if (gmt.tm_wday < 0 || gmt.tm_wday > 6 || gmt.tm_mon < 0 || gmt.tm_mon > 11) {
        return false;
    }

    int n = snprintf(buf, buf_size, "%s, %02d %s %04d %02d:%02d:%02d GMT",
                     wdays[gmt.tm_wday], gmt.tm_mday, months[gmt.tm_mon],
                     gmt.tm_year + 1900, gmt.tm_hour, gmt.tm_min, gmt.tm_sec);
    return n > 0 && (size_t)n < buf_size;
}

static int format_response_headers(char *buf, size_t buf_size,
                                   http_version_t version, int status,
                                   const char *content_type,
                                   uint64_t content_length) {
    const char *ver_str = (version == HTTP_VER_1_0) ? "HTTP/1.0" : "HTTP/1.1";
    const char *reason = http_reason_phrase(status);

    char date_hdr[96];
    char date_val[64];
    if (http_format_date(date_val, sizeof(date_val))) {
        int dn = snprintf(date_hdr, sizeof(date_hdr), "Date: %s\r\n", date_val);
        if (dn < 0 || (size_t)dn >= sizeof(date_hdr)) {
            date_hdr[0] = '\0';
        }
    } else {
        date_hdr[0] = '\0';
    }

    int n = snprintf(buf, buf_size,
                     "%s %d %s\r\n"
                     "%s"
                     "Server: %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %" PRIu64 "\r\n"
                     "X-Content-Type-Options: nosniff\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     ver_str, status, reason,
                     date_hdr,
                     HTTP_SERVER_NAME,
                     content_type,
                     content_length);
    if (n < 0 || (size_t)n >= buf_size) {
        return -1;
    }
    return n;
}

int http_send_error(http_resp_writer_t *w, int status) {
    const char *reason = http_reason_phrase(status);
    char body[160];
    int body_len = snprintf(body, sizeof(body), "%d %s\n", status, reason);
    if (body_len < 0 || (size_t)body_len >= sizeof(body)) {
        return -1;
    }

    char hdr[HTTP_RESPONSE_HDR_SIZE];
    int hdr_len = format_response_headers(hdr, sizeof(hdr), w->version, status,
                                          "text/plain; charset=utf-8",
                                          (uint64_t)body_len);
    if (hdr_len < 0) {
        return -1;
    }

    size_t sent = 0;
    http_io_status_t st = net_send_all(w->fd, w->shutdown_fd,
                                       w->write_deadline_ms,
                                       (const uint8_t *)hdr, (size_t)hdr_len,
                                       &sent);
    w->bytes_sent += sent;
    if (st != HTTP_IO_OK) {
        return -1;
    }

    if (!w->head_only) {
        size_t body_sent = 0;
        st = net_send_all(w->fd, w->shutdown_fd, w->write_deadline_ms,
                          (const uint8_t *)body, (size_t)body_len, &body_sent);
        w->bytes_sent += body_sent;
        if (st != HTTP_IO_OK) {
            return -1;
        }
    }

    return 0;
}

int http_send_file(http_resp_writer_t *w, int file_fd, uint64_t file_size,
                   const char *content_type) {
    char hdr[HTTP_RESPONSE_HDR_SIZE];
    int hdr_len = format_response_headers(hdr, sizeof(hdr), w->version, 200,
                                          content_type, file_size);
    if (hdr_len < 0) {
        return -1;
    }

    size_t sent = 0;
    http_io_status_t st = net_send_all(w->fd, w->shutdown_fd,
                                       w->write_deadline_ms,
                                       (const uint8_t *)hdr, (size_t)hdr_len,
                                       &sent);
    w->bytes_sent += sent;
    if (st != HTTP_IO_OK || w->head_only) {
        return (st == HTTP_IO_OK) ? 0 : -1;
    }

    uint8_t buf[HTTP_FILE_STREAM_SIZE];
    uint64_t remaining = file_size;
    while (remaining > 0) {
        size_t want = sizeof(buf);
        if (remaining < (uint64_t)want) {
            want = (size_t)remaining;
        }

        ssize_t nread = read(file_fd, buf, want);
        if (nread < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (nread == 0) {
            /* File shrank mid-response; close so Content-Length isn't spoofed */
            return -1;
        }

        size_t chunk_sent = 0;
        st = net_send_all(w->fd, w->shutdown_fd, w->write_deadline_ms,
                          buf, (size_t)nread, &chunk_sent);
        w->bytes_sent += chunk_sent;
        if (st != HTTP_IO_OK) {
            return -1;
        }
        remaining -= (uint64_t)nread;
    }

    return 0;
}

void http_send_503_best_effort(int client_fd, int shutdown_fd) {
    http_resp_writer_t w;
    memset(&w, 0, sizeof(w));
    w.fd = client_fd;
    w.shutdown_fd = shutdown_fd;
    w.write_deadline_ms = net_monotonic_ms() + 1000ULL;
    w.version = HTTP_VER_1_1;
    w.head_only = false;
    (void)http_send_error(&w, 503);
}
