#ifndef C_HTTP_SERVER_CONFIG_H
#define C_HTTP_SERVER_CONFIG_H

/*
 * Centralized runtime defaults and protocol safety limits.
 * Keeping every limit here makes it easy to review bounds and
 * avoid magic numbers scattered through the parser and server.
 */

/* Runtime defaults */
#define DEFAULT_BIND_ADDR      "127.0.0.1"
#define DEFAULT_PORT           8080
#define DEFAULT_DOC_ROOT       "./www"
#define DEFAULT_WORKERS        4
#define DEFAULT_QUEUE_CAPACITY 32
#define DEFAULT_LISTEN_BACKLOG 128

/* CLI validation bounds */
#define MAX_WORKERS            128
#define MAX_QUEUE_CAPACITY     4096
#define MAX_PORT_NUMBER        65535

/* HTTP request parsing limits (in bytes / counts) */
#define HTTP_MAX_REQUEST_LINE     (8U * 1024U)   /* Including trailing CRLF */
#define HTTP_MAX_HEADER_LINE      (8U * 1024U)   /* Individual field line incl. CRLF */
#define HTTP_MAX_HEADER_SECTION   (32U * 1024U)  /* All header lines incl. final CRLF */
#define HTTP_MAX_HEADERS          64U            /* Header field count */
#define HTTP_MAX_BODY_BYTES       (1024U * 1024U) /* 1 MiB decoded request content */
#define HTTP_MAX_CHUNK_LINE       (4U * 1024U)   /* Chunk-size line incl. CRLF */
#define HTTP_MAX_TRAILER_SECTION  (8U * 1024U)   /* Trailer section incl. final CRLF */
#define HTTP_MAX_METHOD_LEN       32U
#define HTTP_MAX_TARGET_LEN       HTTP_MAX_REQUEST_LINE
#define HTTP_MAX_AUTHORITY_LEN    512U

/* I/O buffer sizes */
#define HTTP_READ_BUF_SIZE        (8U * 1024U)
#define HTTP_BODY_DISCARD_SIZE    (8U * 1024U)
#define HTTP_FILE_STREAM_SIZE     (16U * 1024U)
#define HTTP_RESPONSE_HDR_SIZE    1024U
#define STATIC_PATH_MAX_LEN       4096U

/* Monotonic I/O deadlines (milliseconds) */
#define HTTP_HEADER_TIMEOUT_MS    10000
#define HTTP_TOTAL_TIMEOUT_MS     30000
#define HTTP_WRITE_TIMEOUT_MS     30000

/* Non-sensitive server identifier */
#define HTTP_SERVER_NAME          "c-http-server"

#endif /* C_HTTP_SERVER_CONFIG_H */
