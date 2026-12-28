#include "server.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int      fd;
    int      shutdown_fd;
    uint64_t deadline_ms;
} conn_read_ctx_t;

static ssize_t conn_read_cb(void *ctx, uint8_t *buf, size_t len,
                            http_io_status_t *status) {
    conn_read_ctx_t *rc = (conn_read_ctx_t *)ctx;
    ssize_t n = -1;
    http_io_status_t st = net_recv_some(rc->fd, rc->shutdown_fd,
                                        rc->deadline_ms, buf, len, &n);
    if (status != NULL) {
        *status = st;
    }
    return n;
}

static void sanitize_log_token(const char *in, char *out, size_t out_size) {
    if (out_size == 0) {
        return;
    }
    if (in == NULL || in[0] == '\0') {
        (void)snprintf(out, out_size, "-");
        return;
    }
    size_t i = 0;
    for (; in[i] != '\0' && i + 1U < out_size; i++) {
        unsigned char c = (unsigned char)in[i];
        /* Emit only printable ASCII so client bytes cannot inject terminal escapes */
        out[i] = (c >= 0x21U && c <= 0x7EU) ? (char)c : '?';
    }
    out[i] = '\0';
}

static void log_request(server_ctx_t *ctx, const char *peer_ip,
                        const char *method, int status, uint64_t bytes_sent,
                        uint64_t elapsed_ms) {
    char safe_ip[64];
    char safe_method[HTTP_MAX_METHOD_LEN];
    sanitize_log_token(peer_ip, safe_ip, sizeof(safe_ip));
    sanitize_log_token(method, safe_method, sizeof(safe_method));

    char ts[32];
    time_t now = time(NULL);
    struct tm gmt;
    if (now != (time_t)-1 && gmtime_r(&now, &gmt) != NULL) {
        if (strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &gmt) == 0) {
            (void)snprintf(ts, sizeof(ts), "-");
        }
    } else {
        (void)snprintf(ts, sizeof(ts), "-");
    }

    int rc = pthread_mutex_lock(&ctx->log_mutex);
    if (rc != 0) {
        return;
    }
    (void)fprintf(stdout, "%s peer=%s method=%s status=%d bytes=%" PRIu64
                          " elapsed_ms=%" PRIu64 "\n",
                  ts, safe_ip, safe_method, status, bytes_sent, elapsed_ms);
    (void)fflush(stdout);
    (void)pthread_mutex_unlock(&ctx->log_mutex);
}

int server_ctx_init(server_ctx_t *ctx, int root_fd, int shutdown_fd) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->root_fd = root_fd;
    ctx->shutdown_fd = shutdown_fd;

    int rc = pthread_mutex_init(&ctx->log_mutex, NULL);
    if (rc != 0) {
        fprintf(stderr, "error: pthread_mutex_init(log_mutex): %s\n",
                strerror(rc));
        return -1;
    }
    ctx->log_mutex_init = true;
    return 0;
}

void server_ctx_destroy(server_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    if (ctx->log_mutex_init) {
        int rc = pthread_mutex_destroy(&ctx->log_mutex);
        if (rc != 0) {
            fprintf(stderr, "error: pthread_mutex_destroy(log_mutex): %s\n",
                    strerror(rc));
        }
        ctx->log_mutex_init = false;
    }
}

void server_handle_client(server_ctx_t *ctx, int client_fd,
                          const char *peer_ip) {
    uint64_t start_ms = net_monotonic_ms();
    uint64_t header_deadline = start_ms + (uint64_t)HTTP_HEADER_TIMEOUT_MS;
    uint64_t total_deadline = start_ms + (uint64_t)HTTP_TOTAL_TIMEOUT_MS;

    conn_read_ctx_t rctx;
    rctx.fd = client_fd;
    rctx.shutdown_fd = ctx->shutdown_fd;
    rctx.deadline_ms = header_deadline;

    http_reader_t reader;
    http_reader_init(&reader, conn_read_cb, &rctx);

    http_request_t req;
    memset(&req, 0, sizeof(req));
    req.version = HTTP_VER_1_1;

    http_resp_writer_t writer;
    memset(&writer, 0, sizeof(writer));
    writer.fd = client_fd;
    writer.shutdown_fd = ctx->shutdown_fd;
    writer.write_deadline_ms = start_ms + (uint64_t)HTTP_WRITE_TIMEOUT_MS;
    writer.version = HTTP_VER_1_1;
    writer.head_only = false;

    int status = 0;
    int err_status = 400;

    /* Stage 1: Parse request line and headers under the header deadline */
    http_parse_result_t pr = http_parse_request(&reader, &req, &err_status);
    writer.version = req.version;
    writer.head_only = (req.method == HTTP_METHOD_HEAD);

    if (pr == HTTP_PARSE_EOF) {
        /* Client disconnected before sending any bytes */
        status = 0;
        goto done;
    }
    if (pr == HTTP_PARSE_SHUTDOWN) {
        status = 0;
        goto done;
    }
    if (pr == HTTP_PARSE_TIMEOUT) {
        status = 408;
        writer.write_deadline_ms = net_monotonic_ms() + 1000ULL;
        (void)http_send_error(&writer, 408);
        goto done;
    }
    if (pr == HTTP_PARSE_IO_ERROR) {
        status = 0;
        goto done;
    }
    if (pr == HTTP_PARSE_ERROR) {
        status = err_status;
        (void)http_send_error(&writer, status);
        goto done;
    }

    /* Stage 2: Frame and discard request body under total request deadline */
    rctx.deadline_ms = total_deadline;
    pr = http_consume_body(&reader, &req, HTTP_MAX_BODY_BYTES, &err_status);
    if (pr == HTTP_PARSE_SHUTDOWN || pr == HTTP_PARSE_IO_ERROR) {
        status = 0;
        goto done;
    }
    if (pr == HTTP_PARSE_TIMEOUT) {
        status = 408;
        writer.write_deadline_ms = net_monotonic_ms() + 1000ULL;
        (void)http_send_error(&writer, 408);
        goto done;
    }
    if (pr == HTTP_PARSE_ERROR) {
        status = err_status;
        (void)http_send_error(&writer, status);
        goto done;
    }

    /* Stage 3: Method routing (only GET and HEAD are implemented) */
    if (req.method != HTTP_METHOD_GET && req.method != HTTP_METHOD_HEAD) {
        status = 501;
        (void)http_send_error(&writer, 501);
        goto done;
    }

    /* Non-empty request bodies on GET/HEAD are rejected after safe framing */
    if (req.body_bytes_consumed > 0) {
        status = 400;
        (void)http_send_error(&writer, 400);
        goto done;
    }

    /* Stage 4: Secure rooted static-file lookup */
    static_file_t file;
    static_status_t ss = static_open_file(ctx->root_fd, req.path, &file);
    if (ss == STATIC_ERR_BAD_PATH) {
        status = 400;
        (void)http_send_error(&writer, 400);
        goto done;
    }
    if (ss == STATIC_ERR_NOT_FOUND) {
        status = 404;
        (void)http_send_error(&writer, 404);
        goto done;
    }
    if (ss != STATIC_OK) {
        status = 500;
        (void)http_send_error(&writer, 500);
        goto done;
    }

    /* Stage 5: Stream response (fresh write deadline) */
    writer.write_deadline_ms = net_monotonic_ms() + (uint64_t)HTTP_WRITE_TIMEOUT_MS;
    status = 200;
    (void)http_send_file(&writer, file.fd, file.size, file.content_type);
    close(file.fd);

done:
    if (status >= 400) {
        /*
         * After an error response (such as 414/431/413/400), unread request
         * bytes may still sit in the socket receive buffer. Half-closing and
         * briefly draining prevents Linux from sending a TCP RST that discards
         * the error response before the client reads it (RFC 9112 Section 9.6).
         */
        net_graceful_close(client_fd, ctx->shutdown_fd, 100);
    } else {
        (void)shutdown(client_fd, SHUT_WR);
        close(client_fd);
    }
    uint64_t elapsed_ms = net_monotonic_ms() - start_ms;
    log_request(ctx, peer_ip, req.method_str, status, writer.bytes_sent,
                elapsed_ms);
}
