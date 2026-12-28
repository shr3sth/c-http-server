#ifndef C_HTTP_SERVER_HTTP_H
#define C_HTTP_SERVER_HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "config.h"

/* HTTP versions accepted by this server */
typedef enum {
    HTTP_VER_UNKNOWN = 0,
    HTTP_VER_1_0     = 10,
    HTTP_VER_1_1     = 11
} http_version_t;

/* Request methods we recognize explicitly */
typedef enum {
    HTTP_METHOD_UNKNOWN = 0,
    HTTP_METHOD_GET,
    HTTP_METHOD_HEAD,
    HTTP_METHOD_OPTIONS,
    HTTP_METHOD_CONNECT
} http_method_t;

/* Request-target syntactic form (RFC 9112 Section 3.2) */
typedef enum {
    HTTP_TARGET_NONE = 0,
    HTTP_TARGET_ORIGIN,
    HTTP_TARGET_ABSOLUTE,
    HTTP_TARGET_ASTERISK,
    HTTP_TARGET_AUTHORITY
} http_target_form_t;

/* Status returned by the pluggable read callback */
typedef enum {
    HTTP_IO_OK = 0,
    HTTP_IO_EOF,
    HTTP_IO_TIMEOUT,
    HTTP_IO_SHUTDOWN,
    HTTP_IO_ERROR
} http_io_status_t;

/*
 * Byte-oriented read callback used by the HTTP parser and body framing.
 * Using a callback keeps the parser independent of sockets so unit tests
 * can feed arbitrary partial buffers (including 1 byte at a time).
 *
 * Returns > 0 for bytes read into buf, 0 on EOF (with *status = HTTP_IO_EOF),
 * or -1 on timeout/shutdown/error (with *status set accordingly).
 */
typedef ssize_t (*http_read_fn)(void *ctx, uint8_t *buf, size_t len,
                                http_io_status_t *status);

/* Buffered reader wrapping http_read_fn */
typedef struct {
    http_read_fn read_fn;
    void        *ctx;
    uint8_t      buf[HTTP_READ_BUF_SIZE];
    size_t       pos;
    size_t       end;
    bool         eof;
} http_reader_t;

/* Parsed HTTP request metadata (all strings are validated and NUL-terminated) */
typedef struct {
    http_method_t      method;
    char               method_str[HTTP_MAX_METHOD_LEN];
    http_version_t     version;
    http_target_form_t target_form;

    /* Path component with query stripped (e.g., "/index.html") */
    char               path[HTTP_MAX_TARGET_LEN];
    /* Authority from absolute-form URI or authority-form target */
    char               authority[HTTP_MAX_AUTHORITY_LEN];
    /* Validated Host header value (empty only if HTTP/1.0 omitted Host) */
    char               host[HTTP_MAX_AUTHORITY_LEN];
    bool               has_host;

    /* Message framing metadata */
    bool               has_content_length;
    uint64_t           content_length;
    bool               has_transfer_encoding;
    bool               te_chunked;
    bool               te_has_unsupported;
    bool               has_unsupported_expect;
    bool               expect_continue;

    /* Populated after http_consume_body() */
    uint64_t           body_bytes_consumed;
} http_request_t;

/* Parser / framing outcome */
typedef enum {
    HTTP_PARSE_OK = 0,
    HTTP_PARSE_EOF,        /* Clean EOF before any request byte */
    HTTP_PARSE_TIMEOUT,
    HTTP_PARSE_SHUTDOWN,
    HTTP_PARSE_IO_ERROR,
    HTTP_PARSE_ERROR       /* Protocol error; error_status holds HTTP code */
} http_parse_result_t;

/* ---- Reader & Parser API (src/http_parser.c) ---- */

void http_reader_init(http_reader_t *r, http_read_fn fn, void *ctx);

/*
 * Parse the request line and header section into req.
 * On HTTP_PARSE_ERROR, *error_status is set to the HTTP status to send
 * (e.g. 400, 414, 417, 431, 501, 505). req->version is populated whenever
 * the version field was recognized so responses can match it.
 */
http_parse_result_t http_parse_request(http_reader_t *r, http_request_t *req,
                                       int *error_status);

/*
 * Safely frame and discard the request content using a fixed-size buffer.
 * Never allocates memory proportional to the claimed Content-Length or chunk size.
 * Checks max_body_bytes strictly against decoded content octets.
 */
http_parse_result_t http_consume_body(http_reader_t *r, http_request_t *req,
                                      uint64_t max_body_bytes,
                                      int *error_status);

/* ---- Response Writer API (src/http_response.c) ---- */

typedef struct {
    int            fd;
    int            shutdown_fd;
    uint64_t       write_deadline_ms;
    uint64_t       bytes_sent;
    http_version_t version;
    bool           head_only;
} http_resp_writer_t;

const char *http_reason_phrase(int status);
bool http_format_date(char *buf, size_t buf_size);

/* Send a short, generic, non-reflective error response. */
int http_send_error(http_resp_writer_t *w, int status);

/* Send a 200 OK static-file response, streaming file_fd in fixed blocks. */
int http_send_file(http_resp_writer_t *w, int file_fd, uint64_t file_size,
                   const char *content_type);

/* Best-effort 503 for overloaded accept queue (short timeout, ignores errors). */
void http_send_503_best_effort(int client_fd, int shutdown_fd);

/* ---- Static File Resolution API (src/static_files.c) ---- */

typedef enum {
    STATIC_OK = 0,
    STATIC_ERR_BAD_PATH,     /* Malformed percent-escape, NUL, ctrl, backslash */
    STATIC_ERR_NOT_FOUND,    /* Missing, dotfile, traversal, symlink, non-regular */
    STATIC_ERR_INTERNAL      /* Unexpected I/O or system failure */
} static_status_t;

typedef struct {
    int         fd;
    uint64_t    size;
    const char *content_type;
} static_file_t;

/*
 * Validate and percent-decode a URL path exactly once.
 * Exposed for unit testing of traversal and encoding edge cases.
 */
static_status_t static_decode_path(const char *raw_path, char *out_buf,
                                   size_t out_size, bool *trailing_slash);

/*
 * Resolve raw_path relative to retained directory descriptor root_fd
 * using openat() one component at a time with O_NOFOLLOW.
 * Never opens outside root_fd and only returns regular files.
 */
static_status_t static_open_file(int root_fd, const char *raw_path,
                                 static_file_t *out_file);

/* Explicit extension-based MIME mapping with safe fallback. */
const char *static_mime_type(const char *path);

#endif /* C_HTTP_SERVER_HTTP_H */
