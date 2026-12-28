#include "http.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const uint8_t *data;
    size_t         len;
    size_t         pos;
    size_t         max_chunk; /* Simulate partial recv() reads */
} mem_src_t;

static ssize_t mem_read_cb(void *ctx, uint8_t *buf, size_t len,
                           http_io_status_t *status) {
    mem_src_t *src = (mem_src_t *)ctx;
    if (src->pos >= src->len) {
        *status = HTTP_IO_EOF;
        return 0;
    }
    size_t avail = src->len - src->pos;
    size_t take = avail;
    if (take > len) {
        take = len;
    }
    if (src->max_chunk > 0 && take > src->max_chunk) {
        take = src->max_chunk;
    }
    memcpy(buf, src->data + src->pos, take);
    src->pos += take;
    *status = HTTP_IO_OK;
    return (ssize_t)take;
}

static http_parse_result_t parse_raw(const char *raw, size_t raw_len,
                                     size_t max_chunk, http_request_t *req,
                                     int *err_status, http_reader_t *reader_out,
                                     mem_src_t *src_out) {
    src_out->data = (const uint8_t *)raw;
    src_out->len = raw_len;
    src_out->pos = 0;
    src_out->max_chunk = max_chunk;
    http_reader_init(reader_out, mem_read_cb, src_out);
    return http_parse_request(reader_out, req, err_status);
}

static int g_tests_run = 0;

#define CHECK(cond) do {                                                     \
    if (!(cond)) {                                                           \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
        exit(1);                                                             \
    }                                                                        \
} while (0)

#define RUN_TEST(fn) do {                                                    \
    fn();                                                                    \
    g_tests_run++;                                                           \
} while (0)

static void test_valid_requests(void) {
    http_request_t req;
    http_reader_t r;
    mem_src_t src;
    int err = 0;

    /* HTTP/1.0 GET without Host */
    const char *r1 = "GET /index.html HTTP/1.0\r\n\r\n";
    CHECK(parse_raw(r1, strlen(r1), 0, &req, &err, &r, &src) == HTTP_PARSE_OK);
    CHECK(req.method == HTTP_METHOD_GET);
    CHECK(req.version == HTTP_VER_1_0);
    CHECK(strcmp(req.path, "/index.html") == 0);
    CHECK(!req.has_host);

    /* HTTP/1.1 HEAD with Host and query string, 1 byte at a time */
    const char *r2 = "HEAD /dir/page.html?a=1&b=2 HTTP/1.1\r\n"
                     "hOsT: Example.COM:8080\r\n"
                     "User-Agent: unit\ttest\r\n\r\n";
    CHECK(parse_raw(r2, strlen(r2), 1, &req, &err, &r, &src) == HTTP_PARSE_OK);
    CHECK(req.method == HTTP_METHOD_HEAD);
    CHECK(req.version == HTTP_VER_1_1);
    CHECK(strcmp(req.path, "/dir/page.html") == 0);
    CHECK(req.has_host);
    CHECK(strcmp(req.host, "Example.COM:8080") == 0);

    /* Case-sensitive method matching */
    const char *r3 = "get / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    CHECK(parse_raw(r3, strlen(r3), 0, &req, &err, &r, &src) == HTTP_PARSE_OK);
    CHECK(req.method == HTTP_METHOD_UNKNOWN);
    CHECK(strcmp(req.method_str, "get") == 0);

    /* obs-text allowed inside header field-value */
    const char r4[] = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Obs: \x80\xff\r\n\r\n";
    CHECK(parse_raw(r4, sizeof(r4) - 1U, 2, &req, &err, &r, &src) == HTTP_PARSE_OK);

    /* IPv6 Host */
    const char *r5 = "GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n";
    CHECK(parse_raw(r5, strlen(r5), 0, &req, &err, &r, &src) == HTTP_PARSE_OK);
    CHECK(strcmp(req.host, "[::1]:8080") == 0);

    /* Empty stream is clean EOF */
    CHECK(parse_raw("", 0, 0, &req, &err, &r, &src) == HTTP_PARSE_EOF);
}

static void test_target_forms_and_versions(void) {
    http_request_t req;
    http_reader_t r;
    mem_src_t src;
    int err = 0;

    /* absolute-form with query; Host must not override authority */
    const char *abs1 = "GET http://origin.test:8080/a/b?x=1 HTTP/1.1\r\n"
                       "Host: other.test\r\n\r\n";
    CHECK(parse_raw(abs1, strlen(abs1), 3, &req, &err, &r, &src) == HTTP_PARSE_OK);
    CHECK(req.target_form == HTTP_TARGET_ABSOLUTE);
    CHECK(strcmp(req.authority, "origin.test:8080") == 0);
    CHECK(strcmp(req.path, "/a/b") == 0);

    /* absolute-form without path normalizes to "/" */
    const char *abs2 = "GET http://origin.test?x=1 HTTP/1.1\r\n"
                       "Host: origin.test\r\n\r\n";
    CHECK(parse_raw(abs2, strlen(abs2), 0, &req, &err, &r, &src) == HTTP_PARSE_OK);
    CHECK(strcmp(req.path, "/") == 0);

    /* Unsupported scheme rejected */
    const char *abs3 = "GET https://origin.test/ HTTP/1.1\r\nHost: a\r\n\r\n";
    CHECK(parse_raw(abs3, strlen(abs3), 0, &req, &err, &r, &src) == HTTP_PARSE_ERROR);
    CHECK(err == 400);

    /* Fragment rejected */
    const char *frag = "GET /index.html#sec HTTP/1.1\r\nHost: a\r\n\r\n";
    CHECK(parse_raw(frag, strlen(frag), 0, &req, &err, &r, &src) == HTTP_PARSE_ERROR);
    CHECK(err == 400);

    /* OPTIONS * and CONNECT authority-form parsed cleanly */
    const char *opt = "OPTIONS * HTTP/1.1\r\nHost: localhost\r\n\r\n";
    CHECK(parse_raw(opt, strlen(opt), 0, &req, &err, &r, &src) == HTTP_PARSE_OK);
    CHECK(req.method == HTTP_METHOD_OPTIONS);
    CHECK(req.target_form == HTTP_TARGET_ASTERISK);

    const char *con = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
    CHECK(parse_raw(con, strlen(con), 0, &req, &err, &r, &src) == HTTP_PARSE_OK);
    CHECK(req.method == HTTP_METHOD_CONNECT);
    CHECK(req.target_form == HTTP_TARGET_AUTHORITY);

    /* GET * rejected */
    const char *bad_star = "GET * HTTP/1.1\r\nHost: localhost\r\n\r\n";
    CHECK(parse_raw(bad_star, strlen(bad_star), 0, &req, &err, &r, &src) == HTTP_PARSE_ERROR);
    CHECK(err == 400);

    /* HTTP/2.0 -> 505 */
    const char *v2 = "GET / HTTP/2.0\r\nHost: localhost\r\n\r\n";
    CHECK(parse_raw(v2, strlen(v2), 0, &req, &err, &r, &src) == HTTP_PARSE_ERROR);
    CHECK(err == 505);

    /* HTTP/0.9 -> 505 */
    const char *v09 = "GET / HTTP/0.9\r\n\r\n";
    CHECK(parse_raw(v09, strlen(v09), 0, &req, &err, &r, &src) == HTTP_PARSE_ERROR);
    CHECK(err == 505);
}

static void test_host_and_header_validation(void) {
    http_request_t req;
    http_reader_t r;
    mem_src_t src;
    int err = 0;

    const char *bad_cases[] = {
        /* Missing Host on HTTP/1.1 */
        "GET / HTTP/1.1\r\n\r\n",
        /* Duplicate Host */
        "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        /* Empty Host */
        "GET / HTTP/1.1\r\nHost:   \r\n\r\n",
        /* Invalid Host with userinfo */
        "GET / HTTP/1.1\r\nHost: user@example.com\r\n\r\n",
        /* Invalid Host port */
        "GET / HTTP/1.1\r\nHost: example.com:99999\r\n\r\n",
        /* Whitespace before colon */
        "GET / HTTP/1.1\r\nHost : localhost\r\n\r\n",
        /* Bare LF */
        "GET / HTTP/1.1\nHost: localhost\n\n",
        /* Bare CR in header */
        "GET / HTTP/1.1\r\nHost: local\rhost\r\n\r\n",
        /* obs-fold (space) */
        "GET / HTTP/1.1\r\nHost: localhost\r\n continued\r\n\r\n",
        /* obs-fold (tab) */
        "GET / HTTP/1.1\r\nHost: localhost\r\n\tcontinued\r\n\r\n",
        /* Control char in header value */
        "GET / HTTP/1.1\r\nHost: localhost\r\nX-Bad: a\x01" "b\r\n\r\n",
        /* DEL in header value */
        "GET / HTTP/1.1\r\nHost: localhost\r\nX-Bad: a\x7f" "b\r\n\r\n",
        /* Double space in request line */
        "GET  / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        /* Trailing space in request line */
        "GET / HTTP/1.1 \r\nHost: localhost\r\n\r\n",
        /* Missing colon */
        "GET / HTTP/1.1\r\nHost: localhost\r\nBadHeader\r\n\r\n",
        /* Backslash in target */
        "GET /a\\b HTTP/1.1\r\nHost: localhost\r\n\r\n"
    };

    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
        CHECK(parse_raw(bad_cases[i], strlen(bad_cases[i]), 0, &req, &err, &r, &src)
              == HTTP_PARSE_ERROR);
        CHECK(err == 400);
    }

    /* NUL byte in header */
    const char nul_hdr[] = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Nul: a\0b\r\n\r\n";
    CHECK(parse_raw(nul_hdr, sizeof(nul_hdr) - 1U, 0, &req, &err, &r, &src)
          == HTTP_PARSE_ERROR);
    CHECK(err == 400);

    /* Expect: 100-continue -> 417 */
    const char *exp = "POST / HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\n\r\n";
    CHECK(parse_raw(exp, strlen(exp), 0, &req, &err, &r, &src) == HTTP_PARSE_ERROR);
    CHECK(err == 417);
}

static void test_content_length_and_te(void) {
    http_request_t req;
    http_reader_t r;
    mem_src_t src;
    int err = 0;

    /* Valid duplicate identical Content-Length (lines + comma list) */
    const char *cl_ok = "POST / HTTP/1.1\r\nHost: a\r\n"
                        "Content-Length: 5, 5\r\n"
                        "Content-Length: 5\r\n\r\nhello";
    CHECK(parse_raw(cl_ok, strlen(cl_ok), 2, &req, &err, &r, &src) == HTTP_PARSE_OK);
    CHECK(req.has_content_length && req.content_length == 5U);
    CHECK(http_consume_body(&r, &req, HTTP_MAX_BODY_BYTES, &err) == HTTP_PARSE_OK);
    CHECK(req.body_bytes_consumed == 5U);

    /* Mismatched Content-Length */
    const char *cl_bad[] = {
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5, 6\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5,\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5a\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9999999999999999999999999\r\n\r\n",
        /* TE + CL */
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
        /* HTTP/1.0 + TE */
        "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
        /* Final coding not chunked */
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n",
        /* chunked before another coding */
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
        /* duplicate chunked */
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
        /* empty TE item */
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, \r\n\r\n"
    };
    for (size_t i = 0; i < sizeof(cl_bad) / sizeof(cl_bad[0]); i++) {
        CHECK(parse_raw(cl_bad[i], strlen(cl_bad[i]), 0, &req, &err, &r, &src)
              == HTTP_PARSE_ERROR);
        CHECK(err == 400);
    }

    /* Unsupported preceding coding with final chunked -> 501 */
    const char *te_gzip = "POST / HTTP/1.1\r\nHost: a\r\n"
                          "Transfer-Encoding: gzip, chunked\r\n\r\n";
    CHECK(parse_raw(te_gzip, strlen(te_gzip), 0, &req, &err, &r, &src) == HTTP_PARSE_ERROR);
    CHECK(err == 501);

    /* Content-Length exceeding max_body_bytes -> 413 */
    const char *cl_big = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2000000\r\n\r\n";
    CHECK(parse_raw(cl_big, strlen(cl_big), 0, &req, &err, &r, &src) == HTTP_PARSE_OK);
    CHECK(http_consume_body(&r, &req, HTTP_MAX_BODY_BYTES, &err) == HTTP_PARSE_ERROR);
    CHECK(err == 413);
}

static void test_chunked_framing(void) {
    http_request_t req;
    http_reader_t r;
    mem_src_t src;
    int err = 0;

    const char *valid = "POST / HTTP/1.1\r\nHost: a\r\n"
                        "Transfer-Encoding: ChUnKeD\r\n\r\n"
                        "5;ext=val\r\nhello\r\n"
                        "6 ; other=1\r\n world\r\n"
                        "0;last=yes\r\n"
                        "X-Checksum: abc123\r\n"
                        "\r\n";

    /* Verify across multiple partial-read granularities including 1 byte */
    size_t splits[] = { 1, 2, 3, 7, 0 };
    for (size_t i = 0; i < sizeof(splits) / sizeof(splits[0]); i++) {
        CHECK(parse_raw(valid, strlen(valid), splits[i], &req, &err, &r, &src)
              == HTTP_PARSE_OK);
        CHECK(http_consume_body(&r, &req, HTTP_MAX_BODY_BYTES, &err)
              == HTTP_PARSE_OK);
        CHECK(req.body_bytes_consumed == 11U);
    }

    /* Invalid chunked payloads */
    const char *bad_chunks[] = {
        /* Invalid hex */
        "zz\r\n\r\n",
        /* Hex overflow */
        "ffffffffffffffffffff\r\n",
        /* Missing trailing CRLF after chunk data */
        "3\r\nabcXX0\r\n\r\n",
        /* Truncated body */
        "5\r\nabc",
        /* Malformed trailer (obs-fold) */
        "0\r\n folded: 1\r\n\r\n",
        /* Forbidden trailer: Content-Length */
        "0\r\nContent-Length: 0\r\n\r\n",
        /* Forbidden trailer: Transfer-Encoding */
        "0\r\nTransfer-Encoding: chunked\r\n\r\n",
        /* Forbidden trailer: Host */
        "0\r\nHost: evil\r\n\r\n",
        /* Junk after chunk size without semicolon */
        "5 junk\r\nhello\r\n0\r\n\r\n"
    };

    for (size_t i = 0; i < sizeof(bad_chunks) / sizeof(bad_chunks[0]); i++) {
        char buf[512];
        int n = snprintf(buf, sizeof(buf),
                         "POST / HTTP/1.1\r\nHost: a\r\n"
                         "Transfer-Encoding: chunked\r\n\r\n%s",
                         bad_chunks[i]);
        CHECK(n > 0 && (size_t)n < sizeof(buf));
        CHECK(parse_raw(buf, (size_t)n, 2, &req, &err, &r, &src) == HTTP_PARSE_OK);
        CHECK(http_consume_body(&r, &req, HTTP_MAX_BODY_BYTES, &err)
              == HTTP_PARSE_ERROR);
        CHECK(err == 400);
    }

    /* Chunked body exceeding max_body_bytes -> 413 */
    const char *big_chunk = "POST / HTTP/1.1\r\nHost: a\r\n"
                            "Transfer-Encoding: chunked\r\n\r\n"
                            "10\r\n0123456789abcdef\r\n0\r\n\r\n";
    CHECK(parse_raw(big_chunk, strlen(big_chunk), 0, &req, &err, &r, &src)
          == HTTP_PARSE_OK);
    CHECK(http_consume_body(&r, &req, 8U, &err) == HTTP_PARSE_ERROR);
    CHECK(err == 413);
}

static void test_limits(void) {
    http_request_t req;
    http_reader_t r;
    mem_src_t src;
    int err = 0;

    /* Oversized request line -> 414 */
    size_t rl_len = HTTP_MAX_REQUEST_LINE + 64U;
    char *rl = calloc(1, rl_len);
    CHECK(rl != NULL);
    memcpy(rl, "GET /", 5);
    memset(rl + 5, 'a', rl_len - 20);
    memcpy(rl + rl_len - 15, " HTTP/1.1\r\n\r\n", 13);
    CHECK(parse_raw(rl, rl_len - 2, 0, &req, &err, &r, &src) == HTTP_PARSE_ERROR);
    CHECK(err == 414);
    free(rl);

    /* Oversized single header line -> 431 */
    size_t hl_len = HTTP_MAX_HEADER_LINE + 128U;
    char *hl = calloc(1, hl_len);
    CHECK(hl != NULL);
    int prefix = snprintf(hl, hl_len, "GET / HTTP/1.1\r\nHost: a\r\nX-Big: ");
    memset(hl + prefix, 'b', hl_len - (size_t)prefix - 5);
    memcpy(hl + hl_len - 5, "\r\n\r\n", 4);
    CHECK(parse_raw(hl, hl_len - 1, 0, &req, &err, &r, &src) == HTTP_PARSE_ERROR);
    CHECK(err == 431);
    free(hl);

    /* Too many headers (> 64) -> 431 */
    char many[4096];
    size_t pos = (size_t)snprintf(many, sizeof(many),
                                  "GET / HTTP/1.1\r\nHost: a\r\n");
    for (size_t i = 0; i < HTTP_MAX_HEADERS; i++) {
        pos += (size_t)snprintf(many + pos, sizeof(many) - pos,
                                "X-H%zu: v\r\n", i);
    }
    pos += (size_t)snprintf(many + pos, sizeof(many) - pos, "\r\n");
    CHECK(parse_raw(many, pos, 0, &req, &err, &r, &src) == HTTP_PARSE_ERROR);
    CHECK(err == 431);

    /* Header section > 32 KiB -> 431 */
    size_t sec_cap = HTTP_MAX_HEADER_SECTION + 8192U;
    char *sec = calloc(1, sec_cap);
    CHECK(sec != NULL);
    size_t spos = (size_t)snprintf(sec, sec_cap, "GET / HTTP/1.1\r\nHost: a\r\n");
    for (int i = 0; i < 6; i++) {
        spos += (size_t)snprintf(sec + spos, sec_cap - spos, "X-P%d: ", i);
        memset(sec + spos, 'c', 6000);
        spos += 6000;
        sec[spos++] = '\r';
        sec[spos++] = '\n';
    }
    sec[spos++] = '\r';
    sec[spos++] = '\n';
    CHECK(parse_raw(sec, spos, 0, &req, &err, &r, &src) == HTTP_PARSE_ERROR);
    CHECK(err == 431);
    free(sec);
}

static void test_path_decoding(void) {
    char out[256];
    bool ts = false;

    CHECK(static_decode_path("/", out, sizeof(out), &ts) == STATIC_OK);
    CHECK(strcmp(out, "/") == 0 && ts);

    /* '+' stays literal */
    CHECK(static_decode_path("/a+b.txt", out, sizeof(out), &ts) == STATIC_OK);
    CHECK(strcmp(out, "/a+b.txt") == 0 && !ts);

    /* Valid escape decoded once */
    CHECK(static_decode_path("/%41%42/c%20d.txt", out, sizeof(out), &ts) == STATIC_OK);
    CHECK(strcmp(out, "/AB/c d.txt") == 0 && !ts);

    /* Double-encoded traversal is NOT decoded twice */
    CHECK(static_decode_path("/%252e%252e/secret", out, sizeof(out), &ts) == STATIC_OK);
    CHECK(strcmp(out, "/%2e%2e/secret") == 0);

    /* Single-encoded dots decode to literal '..' (blocked by segment check) */
    CHECK(static_decode_path("/%2e%2e/secret", out, sizeof(out), &ts) == STATIC_OK);
    CHECK(strcmp(out, "/../secret") == 0);

    /* Rejected bad paths */
    const char *bad_paths[] = {
        "relative",
        "/%2",
        "/%zz",
        "/%",
        "/%00",
        "/%0a",
        "/%7f",
        "/%5c",
        "/a\\b",
        "/%2fetc/passwd",
        "/%2Fetc/passwd",
        "/file#frag"
    };
    for (size_t i = 0; i < sizeof(bad_paths) / sizeof(bad_paths[0]); i++) {
        CHECK(static_decode_path(bad_paths[i], out, sizeof(out), &ts)
              == STATIC_ERR_BAD_PATH);
    }
}

int main(void) {
    RUN_TEST(test_valid_requests);
    RUN_TEST(test_target_forms_and_versions);
    RUN_TEST(test_host_and_header_validation);
    RUN_TEST(test_content_length_and_te);
    RUN_TEST(test_chunked_framing);
    RUN_TEST(test_limits);
    RUN_TEST(test_path_decoding);

    printf("ALL %d UNIT TEST GROUPS PASSED\n", g_tests_run);
    return 0;
}
