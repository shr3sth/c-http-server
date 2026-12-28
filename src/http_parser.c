#include "http.h"

#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

/* ---- Character classification helpers (RFC 9110 Sections 5.5 & 5.6.2) ---- */

static bool is_tchar(unsigned char c) {
    if ((c >= '0' && c <= '9') ||
        (c >= 'a' && c <= 'z') ||
        (c >= 'A' && c <= 'Z')) {
        return true;
    }
    switch (c) {
    case '!': case '#': case '$': case '%': case '&': case '\'':
    case '*': case '+': case '-': case '.': case '^': case '_':
    case '`': case '|': case '~':
        return true;
    default:
        return false;
    }
}

static bool is_ows(unsigned char c) {
    return c == ' ' || c == '\t';
}

/* Field-value / chunk-ext allowed octet: SP, HTAB, VCHAR, or obs-text */
static bool is_field_vchar_or_ws(unsigned char c) {
    return c == '\t' || c == ' ' || (c >= 0x21U && c <= 0x7EU) || c >= 0x80U;
}

static int hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a') + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(c - 'A') + 10;
    }
    return -1;
}

/* ---- Buffered byte reader ---- */

void http_reader_init(http_reader_t *r, http_read_fn fn, void *ctx) {
    memset(r, 0, sizeof(*r));
    r->read_fn = fn;
    r->ctx = ctx;
}

static http_io_status_t reader_fill(http_reader_t *r) {
    if (r->eof) {
        return HTTP_IO_EOF;
    }
    http_io_status_t st = HTTP_IO_OK;
    ssize_t n = r->read_fn(r->ctx, r->buf, sizeof(r->buf), &st);
    if (n > 0) {
        r->pos = 0;
        r->end = (size_t)n;
        return HTTP_IO_OK;
    }
    if (n == 0) {
        r->eof = true;
        return HTTP_IO_EOF;
    }
    return (st != HTTP_IO_OK) ? st : HTTP_IO_ERROR;
}

static http_io_status_t reader_next_byte(http_reader_t *r, uint8_t *out) {
    if (r->pos >= r->end) {
        http_io_status_t st = reader_fill(r);
        if (st != HTTP_IO_OK) {
            return st;
        }
    }
    *out = r->buf[r->pos++];
    return HTTP_IO_OK;
}

/*
 * Read a strict CRLF-terminated line into out (without the CRLF).
 * max_wire_len counts the trailing CRLF bytes as well.
 * Rejects NUL, bare LF, and bare CR.
 */
static http_parse_result_t read_crlf_line(http_reader_t *r, char *out,
                                          size_t out_cap, size_t max_wire_len,
                                          size_t *out_len, bool *too_long,
                                          int *error_status) {
    if (too_long != NULL) {
        *too_long = false;
    }
    *out_len = 0;

    if (max_wire_len < 2 || out_cap == 0) {
        *error_status = 500;
        return HTTP_PARSE_ERROR;
    }
    size_t max_content = max_wire_len - 2U;
    if (max_content >= out_cap) {
        max_content = out_cap - 1U;
    }

    size_t len = 0;
    bool saw_cr = false;

    for (;;) {
        uint8_t b = 0;
        http_io_status_t st = reader_next_byte(r, &b);
        if (st == HTTP_IO_EOF) {
            if (len == 0 && !saw_cr) {
                return HTTP_PARSE_EOF;
            }
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }
        if (st == HTTP_IO_TIMEOUT) {
            return HTTP_PARSE_TIMEOUT;
        }
        if (st == HTTP_IO_SHUTDOWN) {
            return HTTP_PARSE_SHUTDOWN;
        }
        if (st != HTTP_IO_OK) {
            return HTTP_PARSE_IO_ERROR;
        }

        if (b == '\0') {
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }

        if (saw_cr) {
            if (b == '\n') {
                out[len] = '\0';
                *out_len = len;
                return HTTP_PARSE_OK;
            }
            /* Bare CR not followed by LF */
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }

        if (b == '\r') {
            saw_cr = true;
            continue;
        }
        if (b == '\n') {
            /* Bare LF without preceding CR */
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }

        if (len >= max_content) {
            if (too_long != NULL) {
                *too_long = true;
            }
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }
        out[len++] = (char)b;
    }
}

static http_parse_result_t discard_exact(http_reader_t *r, uint64_t count,
                                         int *error_status) {
    uint8_t trash[HTTP_BODY_DISCARD_SIZE];
    uint64_t remaining = count;

    while (remaining > 0) {
        size_t want = sizeof(trash);
        if (remaining < (uint64_t)want) {
            want = (size_t)remaining;
        }

        /* Drain buffered bytes first */
        if (r->pos < r->end) {
            size_t avail = r->end - r->pos;
            size_t take = (avail < want) ? avail : want;
            r->pos += take;
            remaining -= (uint64_t)take;
            continue;
        }

        http_io_status_t st = HTTP_IO_OK;
        ssize_t n = r->read_fn(r->ctx, trash, want, &st);
        if (n > 0) {
            remaining -= (uint64_t)n;
            continue;
        }
        if (n == 0) {
            r->eof = true;
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }
        if (st == HTTP_IO_TIMEOUT) {
            return HTTP_PARSE_TIMEOUT;
        }
        if (st == HTTP_IO_SHUTDOWN) {
            return HTTP_PARSE_SHUTDOWN;
        }
        return HTTP_PARSE_IO_ERROR;
    }

    return HTTP_PARSE_OK;
}

static http_parse_result_t expect_crlf(http_reader_t *r, int *error_status) {
    uint8_t b1 = 0;
    uint8_t b2 = 0;
    http_io_status_t st = reader_next_byte(r, &b1);
    if (st == HTTP_IO_TIMEOUT) {
        return HTTP_PARSE_TIMEOUT;
    }
    if (st == HTTP_IO_SHUTDOWN) {
        return HTTP_PARSE_SHUTDOWN;
    }
    if (st != HTTP_IO_OK) {
        *error_status = 400;
        return (st == HTTP_IO_EOF) ? HTTP_PARSE_ERROR : HTTP_PARSE_IO_ERROR;
    }

    st = reader_next_byte(r, &b2);
    if (st == HTTP_IO_TIMEOUT) {
        return HTTP_PARSE_TIMEOUT;
    }
    if (st == HTTP_IO_SHUTDOWN) {
        return HTTP_PARSE_SHUTDOWN;
    }
    if (st != HTTP_IO_OK) {
        *error_status = 400;
        return (st == HTTP_IO_EOF) ? HTTP_PARSE_ERROR : HTTP_PARSE_IO_ERROR;
    }

    if (b1 != '\r' || b2 != '\n') {
        *error_status = 400;
        return HTTP_PARSE_ERROR;
    }
    return HTTP_PARSE_OK;
}

/* ---- Authority, Host, Content-Length, and Transfer-Encoding validators ---- */

static bool is_valid_host_char(unsigned char c) {
    if ((c >= '0' && c <= '9') ||
        (c >= 'a' && c <= 'z') ||
        (c >= 'A' && c <= 'Z')) {
        return true;
    }
    switch (c) {
    case '-': case '.': case '_': case '~':
    case '!': case '$': case '&': case '\'':
    case '(': case ')': case '*': case '+':
    case ',': case ';': case '=': case '%':
        return true;
    default:
        return false;
    }
}

static bool parse_port_str(const char *s, size_t len, int *out_port) {
    if (len == 0 || len > 5U) {
        return false;
    }
    unsigned int val = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        val = val * 10U + (unsigned int)(s[i] - '0');
        if (val > 65535U) {
            return false;
        }
    }
    if (out_port != NULL) {
        *out_port = (int)val;
    }
    return true;
}

/* Validate RFC 9110 Host / RFC 3986 authority without userinfo */
static bool validate_authority(const char *s, size_t len, bool require_port) {
    if (len == 0 || len >= HTTP_MAX_AUTHORITY_LEN) {
        return false;
    }

    bool has_port = false;
    size_t i = 0;

    if (s[0] == '[') {
        /* IPv6 literal: [hex:.:] */
        i = 1;
        size_t close_pos = 0;
        while (i < len && s[i] != ']') {
            unsigned char c = (unsigned char)s[i];
            if (!isxdigit(c) && c != ':' && c != '.') {
                return false;
            }
            i++;
        }
        if (i == 1 || i >= len || s[i] != ']') {
            return false;
        }
        close_pos = i;
        (void)close_pos;
        i++;
        if (i < len) {
            if (s[i] != ':') {
                return false;
            }
            i++;
            if (!parse_port_str(s + i, len - i, NULL)) {
                return false;
            }
            has_port = true;
        }
    } else {
        /* reg-name or IPv4 address */
        size_t host_end = len;
        for (size_t j = 0; j < len; j++) {
            unsigned char c = (unsigned char)s[j];
            if (c == ':') {
                host_end = j;
                break;
            }
            if (!is_valid_host_char(c)) {
                return false;
            }
            if (c == '%') {
                if (j + 2U >= len ||
                    hex_val((unsigned char)s[j + 1U]) < 0 ||
                    hex_val((unsigned char)s[j + 2U]) < 0) {
                    return false;
                }
                j += 2U;
            }
        }
        if (host_end == 0) {
            return false;
        }
        if (host_end < len) {
            if (!parse_port_str(s + host_end + 1U, len - host_end - 1U, NULL)) {
                return false;
            }
            has_port = true;
        }
    }

    if (require_port && !has_port) {
        return false;
    }
    return true;
}

static void trim_ows(const char *s, size_t len, const char **out_ptr,
                     size_t *out_len) {
    size_t start = 0;
    size_t end = len;
    while (start < end && is_ows((unsigned char)s[start])) {
        start++;
    }
    while (end > start && is_ows((unsigned char)s[end - 1U])) {
        end--;
    }
    *out_ptr = s + start;
    *out_len = end - start;
}

static bool parse_uint64_decimal(const char *s, size_t len, uint64_t *out) {
    if (len == 0) {
        return false;
    }
    uint64_t val = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') {
            return false;
        }
        uint64_t digit = (uint64_t)(c - '0');
        if (val > (UINT64_MAX - digit) / UINT64_C(10)) {
            return false;
        }
        val = val * UINT64_C(10) + digit;
    }
    *out = val;
    return true;
}

/*
 * Parse Content-Length according to RFC 9112 Section 6.3 item 5:
 * Repeated field lines or comma-separated lists are accepted only when
 * every item is a valid unsigned decimal and all values are identical.
 */
static bool parse_content_length_value(http_request_t *req, const char *val,
                                       size_t len) {
    if (len == 0) {
        return false;
    }
    size_t pos = 0;
    while (pos <= len) {
        size_t comma = pos;
        while (comma < len && val[comma] != ',') {
            comma++;
        }
        const char *item = NULL;
        size_t item_len = 0;
        trim_ows(val + pos, comma - pos, &item, &item_len);

        uint64_t parsed = 0;
        if (!parse_uint64_decimal(item, item_len, &parsed)) {
            return false;
        }
        if (req->has_content_length && req->content_length != parsed) {
            return false;
        }
        req->has_content_length = true;
        req->content_length = parsed;

        if (comma == len) {
            break;
        }
        pos = comma + 1U;
    }
    return true;
}

/*
 * Parse Transfer-Encoding field line as an ordered comma-separated list.
 * Enforces that 'chunked' cannot appear twice or before another coding.
 */
static bool parse_transfer_encoding_value(http_request_t *req, const char *val,
                                          size_t len) {
    if (len == 0) {
        return false;
    }
    size_t pos = 0;
    while (pos <= len) {
        size_t comma = pos;
        while (comma < len && val[comma] != ',') {
            comma++;
        }
        const char *item = NULL;
        size_t item_len = 0;
        trim_ows(val + pos, comma - pos, &item, &item_len);

        if (item_len == 0) {
            return false;
        }
        for (size_t i = 0; i < item_len; i++) {
            if (!is_tchar((unsigned char)item[i])) {
                return false;
            }
        }

        /* Once chunked has appeared, no further transfer coding is valid */
        if (req->te_chunked) {
            return false;
        }

        req->has_transfer_encoding = true;
        if (item_len == 7U && strncasecmp(item, "chunked", 7U) == 0) {
            req->te_chunked = true;
        } else {
            req->te_has_unsupported = true;
        }

        if (comma == len) {
            break;
        }
        pos = comma + 1U;
    }
    return true;
}

static bool is_valid_target_byte(unsigned char c) {
    return c >= 0x21U && c <= 0x7EU && c != '\\';
}

/* ---- Request-line parsing ---- */

static bool parse_request_target(http_request_t *req, const char *target,
                                 size_t len, int *error_status) {
    if (len == 0) {
        *error_status = 400;
        return false;
    }

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)target[i];
        if (!is_valid_target_byte(c)) {
            *error_status = 400;
            return false;
        }
        if (c == '#') {
            /* Fragments are never sent in HTTP request-targets */
            *error_status = 400;
            return false;
        }
    }

    /* origin-form: /path[?query] */
    if (target[0] == '/') {
        const char *q = memchr(target, '?', len);
        size_t path_len = (q != NULL) ? (size_t)(q - target) : len;
        if (path_len >= sizeof(req->path)) {
            *error_status = 414;
            return false;
        }
        memcpy(req->path, target, path_len);
        req->path[path_len] = '\0';
        req->target_form = HTTP_TARGET_ORIGIN;
        return true;
    }

    /* asterisk-form: "*" (valid only for OPTIONS) */
    if (len == 1U && target[0] == '*') {
        if (req->method != HTTP_METHOD_OPTIONS) {
            *error_status = 400;
            return false;
        }
        req->path[0] = '*';
        req->path[1] = '\0';
        req->target_form = HTTP_TARGET_ASTERISK;
        return true;
    }

    /* absolute-form: http://authority[/path][?query] */
    if (len >= 7U && strncasecmp(target, "http://", 7U) == 0) {
        const char *auth_start = target + 7U;
        size_t rest_len = len - 7U;
        size_t auth_len = 0;
        while (auth_len < rest_len &&
               auth_start[auth_len] != '/' &&
               auth_start[auth_len] != '?') {
            auth_len++;
        }
        if (!validate_authority(auth_start, auth_len, false)) {
            *error_status = 400;
            return false;
        }
        memcpy(req->authority, auth_start, auth_len);
        req->authority[auth_len] = '\0';

        const char *after_auth = auth_start + auth_len;
        size_t after_len = rest_len - auth_len;
        if (after_len == 0 || after_auth[0] == '?') {
            req->path[0] = '/';
            req->path[1] = '\0';
        } else {
            const char *q = memchr(after_auth, '?', after_len);
            size_t path_len = (q != NULL) ? (size_t)(q - after_auth) : after_len;
            if (path_len >= sizeof(req->path)) {
                *error_status = 414;
                return false;
            }
            memcpy(req->path, after_auth, path_len);
            req->path[path_len] = '\0';
        }
        req->target_form = HTTP_TARGET_ABSOLUTE;
        return true;
    }

    /* authority-form: host:port (valid only for CONNECT) */
    if (req->method == HTTP_METHOD_CONNECT) {
        if (!validate_authority(target, len, true)) {
            *error_status = 400;
            return false;
        }
        memcpy(req->authority, target, len);
        req->authority[len] = '\0';
        req->target_form = HTTP_TARGET_AUTHORITY;
        return true;
    }

    *error_status = 400;
    return false;
}

static bool parse_request_line(http_request_t *req, const char *line,
                               size_t len, int *error_status) {
    if (len == 0) {
        *error_status = 400;
        return false;
    }

    /* Exactly three components separated by single SP (RFC 9112 Section 3) */
    const char *sp1 = memchr(line, ' ', len);
    if (sp1 == NULL || sp1 == line) {
        *error_status = 400;
        return false;
    }
    size_t method_len = (size_t)(sp1 - line);

    const char *after_sp1 = sp1 + 1;
    size_t rem1 = len - method_len - 1U;
    const char *sp2 = memchr(after_sp1, ' ', rem1);
    if (sp2 == NULL || sp2 == after_sp1) {
        *error_status = 400;
        return false;
    }
    size_t target_len = (size_t)(sp2 - after_sp1);

    const char *ver = sp2 + 1;
    size_t ver_len = rem1 - target_len - 1U;

    /* Reject extra spaces inside version or trailing whitespace */
    if (ver_len == 0 || memchr(ver, ' ', ver_len) != NULL) {
        *error_status = 400;
        return false;
    }

    /* Validate method token (case-sensitive) */
    for (size_t i = 0; i < method_len; i++) {
        if (!is_tchar((unsigned char)line[i])) {
            *error_status = 400;
            return false;
        }
    }

    /* Validate HTTP-version syntax before recognizing version */
    if (ver_len != 8U ||
        memcmp(ver, "HTTP/", 5U) != 0 ||
        !isdigit((unsigned char)ver[5]) ||
        ver[6] != '.' ||
        !isdigit((unsigned char)ver[7])) {
        *error_status = 400;
        return false;
    }

    if (ver[5] == '1' && ver[7] == '0') {
        req->version = HTTP_VER_1_0;
    } else if (ver[5] == '1' && ver[7] == '1') {
        req->version = HTTP_VER_1_1;
    } else {
        req->version = HTTP_VER_UNKNOWN;
        *error_status = 505;
        return false;
    }

    /* Copy method string safely for logging and routing */
    size_t copy_mlen = (method_len < sizeof(req->method_str) - 1U)
                           ? method_len
                           : sizeof(req->method_str) - 1U;
    memcpy(req->method_str, line, copy_mlen);
    req->method_str[copy_mlen] = '\0';

    if (method_len == 3U && memcmp(line, "GET", 3U) == 0) {
        req->method = HTTP_METHOD_GET;
    } else if (method_len == 4U && memcmp(line, "HEAD", 4U) == 0) {
        req->method = HTTP_METHOD_HEAD;
    } else if (method_len == 7U && memcmp(line, "OPTIONS", 7U) == 0) {
        req->method = HTTP_METHOD_OPTIONS;
    } else if (method_len == 7U && memcmp(line, "CONNECT", 7U) == 0) {
        req->method = HTTP_METHOD_CONNECT;
    } else {
        req->method = HTTP_METHOD_UNKNOWN;
    }

    return parse_request_target(req, after_sp1, target_len, error_status);
}

static bool validate_header_value_bytes(const char *val, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (!is_field_vchar_or_ws((unsigned char)val[i])) {
            return false;
        }
    }
    return true;
}

static bool parse_header_line(const char *line, size_t len,
                              const char **out_name, size_t *out_name_len,
                              const char **out_val, size_t *out_val_len) {
    /* Reject obsolete line folding (obs-fold) */
    if (len == 0 || is_ows((unsigned char)line[0])) {
        return false;
    }

    const char *colon = memchr(line, ':', len);
    if (colon == NULL || colon == line) {
        return false;
    }

    size_t name_len = (size_t)(colon - line);
    /* Token check rejects whitespace before colon as well as control chars */
    for (size_t i = 0; i < name_len; i++) {
        if (!is_tchar((unsigned char)line[i])) {
            return false;
        }
    }

    const char *raw_val = colon + 1;
    size_t raw_val_len = len - name_len - 1U;
    if (!validate_header_value_bytes(raw_val, raw_val_len)) {
        return false;
    }

    *out_name = line;
    *out_name_len = name_len;
    trim_ows(raw_val, raw_val_len, out_val, out_val_len);
    return true;
}

static bool name_equals_ci(const char *name, size_t name_len, const char *lit) {
    size_t lit_len = strlen(lit);
    return name_len == lit_len && strncasecmp(name, lit, lit_len) == 0;
}

http_parse_result_t http_parse_request(http_reader_t *r, http_request_t *req,
                                       int *error_status) {
    memset(req, 0, sizeof(*req));
    req->version = HTTP_VER_1_1;
    *error_status = 400;

    char line[HTTP_MAX_REQUEST_LINE];
    size_t line_len = 0;
    bool too_long = false;

    http_parse_result_t res = read_crlf_line(r, line, sizeof(line),
                                             HTTP_MAX_REQUEST_LINE,
                                             &line_len, &too_long,
                                             error_status);
    if (res != HTTP_PARSE_OK) {
        if (res == HTTP_PARSE_ERROR && too_long) {
            *error_status = 414;
        }
        return res;
    }

    if (!parse_request_line(req, line, line_len, error_status)) {
        return HTTP_PARSE_ERROR;
    }

    size_t total_hdr_bytes = 0;
    size_t hdr_count = 0;

    for (;;) {
        res = read_crlf_line(r, line, sizeof(line), HTTP_MAX_HEADER_LINE,
                             &line_len, &too_long, error_status);
        if (res != HTTP_PARSE_OK) {
            if (res == HTTP_PARSE_ERROR && too_long) {
                *error_status = 431;
            } else if (res == HTTP_PARSE_EOF) {
                *error_status = 400;
                return HTTP_PARSE_ERROR;
            }
            return res;
        }

        if (total_hdr_bytes > HTTP_MAX_HEADER_SECTION - 2U ||
            line_len > HTTP_MAX_HEADER_SECTION - 2U - total_hdr_bytes) {
            *error_status = 431;
            return HTTP_PARSE_ERROR;
        }
        total_hdr_bytes += line_len + 2U;

        /* Empty line ends header section */
        if (line_len == 0) {
            break;
        }

        if (hdr_count >= HTTP_MAX_HEADERS) {
            *error_status = 431;
            return HTTP_PARSE_ERROR;
        }
        hdr_count++;

        const char *name = NULL;
        size_t name_len = 0;
        const char *val = NULL;
        size_t val_len = 0;
        if (!parse_header_line(line, line_len, &name, &name_len, &val, &val_len)) {
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }

        if (name_equals_ci(name, name_len, "Host")) {
            if (req->has_host || !validate_authority(val, val_len, false)) {
                *error_status = 400;
                return HTTP_PARSE_ERROR;
            }
            memcpy(req->host, val, val_len);
            req->host[val_len] = '\0';
            req->has_host = true;
        } else if (name_equals_ci(name, name_len, "Content-Length")) {
            if (!parse_content_length_value(req, val, val_len)) {
                *error_status = 400;
                return HTTP_PARSE_ERROR;
            }
        } else if (name_equals_ci(name, name_len, "Transfer-Encoding")) {
            if (req->version == HTTP_VER_1_0 ||
                !parse_transfer_encoding_value(req, val, val_len)) {
                *error_status = 400;
                return HTTP_PARSE_ERROR;
            }
        } else if (name_equals_ci(name, name_len, "Expect")) {
            if (val_len > 0) {
                if (val_len == 12U && strncasecmp(val, "100-continue", 12U) == 0) {
                    req->expect_continue = true;
                } else {
                    req->has_unsupported_expect = true;
                }
            }
        }
    }

    /* HTTP/1.1 requires exactly one valid Host field (RFC 9112 Section 3.2) */
    if (req->version == HTTP_VER_1_1 && !req->has_host) {
        *error_status = 400;
        return HTTP_PARSE_ERROR;
    }

    /* Reject ambiguous TE + CL framing (RFC 9112 Section 6.3 item 3) */
    if (req->has_transfer_encoding && req->has_content_length) {
        *error_status = 400;
        return HTTP_PARSE_ERROR;
    }

    /* Final transfer coding on a request must be chunked */
    if (req->has_transfer_encoding) {
        if (!req->te_chunked) {
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }
        if (req->te_has_unsupported) {
            *error_status = 501;
            return HTTP_PARSE_ERROR;
        }
    }

    /* Reject Expect: 100-continue or other expectations with 417 */
    if (req->expect_continue || req->has_unsupported_expect) {
        *error_status = 417;
        return HTTP_PARSE_ERROR;
    }

    return HTTP_PARSE_OK;
}

/* ---- Chunked framing and bounded trailer parsing ---- */

static bool parse_chunk_size_line(const char *line, size_t len,
                                  uint64_t *out_size) {
    if (len == 0) {
        return false;
    }

    size_t i = 0;
    uint64_t val = 0;
    while (i < len) {
        int d = hex_val((unsigned char)line[i]);
        if (d < 0) {
            break;
        }
        if (val > (UINT64_MAX - (uint64_t)d) / UINT64_C(16)) {
            return false;
        }
        val = val * UINT64_C(16) + (uint64_t)d;
        i++;
    }
    if (i == 0) {
        return false;
    }

    /* Skip optional BWS before chunk extension semicolon */
    while (i < len && is_ows((unsigned char)line[i])) {
        i++;
    }
    if (i < len) {
        if (line[i] != ';') {
            return false;
        }
        /* Validate chunk extension characters without acting on them */
        for (; i < len; i++) {
            if (!is_field_vchar_or_ws((unsigned char)line[i])) {
                return false;
            }
        }
    }

    *out_size = val;
    return true;
}

static bool is_forbidden_trailer(const char *name, size_t name_len) {
    static const char *const forbidden[] = {
        "content-length", "transfer-encoding", "host", "expect", "trailer", "te",
        "connection", "upgrade", "keep-alive", "proxy-connection",
        "content-encoding", "content-type", "content-range",
        "authorization", "proxy-authorization", "cookie", "set-cookie",
        "www-authenticate", "proxy-authenticate", "location", "max-forwards",
        "cache-control", "pragma", "expires", "range", "if-match",
        "if-none-match", "if-modified-since", "if-unmodified-since", "if-range"
    };
    for (size_t i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
        if (name_equals_ci(name, name_len, forbidden[i])) {
            return true;
        }
    }
    return false;
}

static http_parse_result_t consume_chunked_body(http_reader_t *r,
                                                http_request_t *req,
                                                uint64_t max_body_bytes,
                                                int *error_status) {
    char line[HTTP_MAX_TRAILER_SECTION];
    size_t line_len = 0;
    bool too_long = false;
    uint64_t decoded_total = 0;

    for (;;) {
        http_parse_result_t res = read_crlf_line(r, line, sizeof(line),
                                                 HTTP_MAX_CHUNK_LINE,
                                                 &line_len, &too_long,
                                                 error_status);
        if (res != HTTP_PARSE_OK) {
            if (res == HTTP_PARSE_EOF) {
                *error_status = 400;
                return HTTP_PARSE_ERROR;
            }
            if (res == HTTP_PARSE_ERROR && too_long) {
                *error_status = 400;
            }
            return res;
        }

        uint64_t chunk_size = 0;
        if (!parse_chunk_size_line(line, line_len, &chunk_size)) {
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }

        if (chunk_size == 0) {
            break;
        }

        if (chunk_size > max_body_bytes ||
            decoded_total > max_body_bytes - chunk_size) {
            *error_status = 413;
            return HTTP_PARSE_ERROR;
        }

        res = discard_exact(r, chunk_size, error_status);
        if (res != HTTP_PARSE_OK) {
            return res;
        }

        res = expect_crlf(r, error_status);
        if (res != HTTP_PARSE_OK) {
            return res;
        }

        decoded_total += chunk_size;
    }

    /* Consume trailer section under strict size and count limits */
    size_t trailer_bytes = 0;
    size_t trailer_count = 0;
    for (;;) {
        http_parse_result_t res = read_crlf_line(r, line, sizeof(line),
                                                 HTTP_MAX_TRAILER_SECTION,
                                                 &line_len, &too_long,
                                                 error_status);
        if (res != HTTP_PARSE_OK) {
            if (res == HTTP_PARSE_EOF) {
                *error_status = 400;
                return HTTP_PARSE_ERROR;
            }
            if (res == HTTP_PARSE_ERROR && too_long) {
                *error_status = 400;
            }
            return res;
        }

        if (trailer_bytes > HTTP_MAX_TRAILER_SECTION - 2U ||
            line_len > HTTP_MAX_TRAILER_SECTION - 2U - trailer_bytes) {
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }
        trailer_bytes += line_len + 2U;

        if (line_len == 0) {
            break;
        }

        if (trailer_count >= HTTP_MAX_HEADERS) {
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }
        trailer_count++;

        const char *name = NULL;
        size_t name_len = 0;
        const char *val = NULL;
        size_t val_len = 0;
        if (!parse_header_line(line, line_len, &name, &name_len, &val, &val_len)) {
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }
        if (is_forbidden_trailer(name, name_len)) {
            *error_status = 400;
            return HTTP_PARSE_ERROR;
        }
    }

    req->body_bytes_consumed = decoded_total;
    return HTTP_PARSE_OK;
}

http_parse_result_t http_consume_body(http_reader_t *r, http_request_t *req,
                                      uint64_t max_body_bytes,
                                      int *error_status) {
    req->body_bytes_consumed = 0;
    *error_status = 400;

    if (req->has_transfer_encoding && req->te_chunked) {
        return consume_chunked_body(r, req, max_body_bytes, error_status);
    }

    if (req->has_content_length) {
        if (req->content_length > max_body_bytes) {
            *error_status = 413;
            return HTTP_PARSE_ERROR;
        }
        if (req->content_length == 0) {
            return HTTP_PARSE_OK;
        }
        http_parse_result_t res = discard_exact(r, req->content_length,
                                                error_status);
        if (res != HTTP_PARSE_OK) {
            return res;
        }
        req->body_bytes_consumed = req->content_length;
        return HTTP_PARSE_OK;
    }

    return HTTP_PARSE_OK;
}
