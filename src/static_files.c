#include "http.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static int hex_digit_value(unsigned char c) {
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

/*
 * Percent-decode raw_path strictly once.
 * Security decisions:
 *   - Must begin with '/'.
 *   - '+' is treated as a literal plus (not a space).
 *   - Malformed '%' sequences are rejected.
 *   - Decoded NUL, control bytes (< 0x20), DEL (0x7F), and '\' are rejected.
 *   - Encoded slashes (%2f / %2F) are rejected so delimiters cannot be smuggled.
 *   - Fragments ('#') are rejected if somehow present.
 */
static_status_t static_decode_path(const char *raw_path, char *out_buf,
                                   size_t out_size, bool *trailing_slash) {
    if (raw_path == NULL || out_buf == NULL || out_size < 2 || raw_path[0] != '/') {
        return STATIC_ERR_BAD_PATH;
    }

    size_t out_len = 0;
    for (size_t i = 0; raw_path[i] != '\0'; i++) {
        unsigned char c = (unsigned char)raw_path[i];
        unsigned char decoded = c;

        if (c == '#') {
            return STATIC_ERR_BAD_PATH;
        }
        if (c == '%') {
            unsigned char hi_ch = (unsigned char)raw_path[i + 1U];
            unsigned char lo_ch = (hi_ch != '\0') ? (unsigned char)raw_path[i + 2U] : 0;
            int hi = hex_digit_value(hi_ch);
            int lo = hex_digit_value(lo_ch);
            if (hi < 0 || lo < 0) {
                return STATIC_ERR_BAD_PATH;
            }
            decoded = (unsigned char)((hi << 4) | lo);
            /* Reject encoded slash to prevent delimiter confusion */
            if (decoded == '/') {
                return STATIC_ERR_BAD_PATH;
            }
            i += 2U;
        }

        if (decoded == '\0' || decoded < 0x20U || decoded == 0x7FU ||
            decoded == '\\') {
            return STATIC_ERR_BAD_PATH;
        }

        if (out_len + 1U >= out_size) {
            return STATIC_ERR_BAD_PATH;
        }
        out_buf[out_len++] = (char)decoded;
    }

    out_buf[out_len] = '\0';
    if (trailing_slash != NULL) {
        *trailing_slash = (out_len > 0 && out_buf[out_len - 1U] == '/');
    }
    return STATIC_OK;
}

const char *static_mime_type(const char *path) {
    if (path == NULL) {
        return "application/octet-stream";
    }
    const char *base = strrchr(path, '/');
    const char *name = (base != NULL) ? base + 1 : path;
    const char *dot = strrchr(name, '.');
    if (dot == NULL || dot == name || dot[1] == '\0') {
        return "application/octet-stream";
    }

    const char *ext = dot + 1;
    if (strcasecmp(ext, "html") == 0 || strcasecmp(ext, "htm") == 0) {
        return "text/html; charset=utf-8";
    }
    if (strcasecmp(ext, "css") == 0) {
        return "text/css; charset=utf-8";
    }
    if (strcasecmp(ext, "js") == 0 || strcasecmp(ext, "mjs") == 0) {
        return "text/javascript; charset=utf-8";
    }
    if (strcasecmp(ext, "json") == 0) {
        return "application/json; charset=utf-8";
    }
    if (strcasecmp(ext, "txt") == 0) {
        return "text/plain; charset=utf-8";
    }
    if (strcasecmp(ext, "svg") == 0) {
        return "image/svg+xml";
    }
    if (strcasecmp(ext, "png") == 0) {
        return "image/png";
    }
    if (strcasecmp(ext, "jpg") == 0 || strcasecmp(ext, "jpeg") == 0) {
        return "image/jpeg";
    }
    if (strcasecmp(ext, "gif") == 0) {
        return "image/gif";
    }
    if (strcasecmp(ext, "webp") == 0) {
        return "image/webp";
    }
    if (strcasecmp(ext, "ico") == 0) {
        return "image/x-icon";
    }
    if (strcasecmp(ext, "pdf") == 0) {
        return "application/pdf";
    }
    return "application/octet-stream";
}

static static_status_t open_index_in_dir(int dir_fd, static_file_t *out_file) {
    int fd = openat(dir_fd, "index.html",
                    O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT || errno == ELOOP || errno == ENOTDIR ||
            errno == EACCES) {
            return STATIC_ERR_NOT_FOUND;
        }
        return STATIC_ERR_INTERNAL;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return STATIC_ERR_INTERNAL;
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return STATIC_ERR_NOT_FOUND;
    }

    out_file->fd = fd;
    out_file->size = (uint64_t)st.st_size;
    out_file->content_type = "text/html; charset=utf-8";
    return STATIC_OK;
}

static static_status_t map_open_errno(int err) {
    if (err == ENOENT || err == ELOOP || err == ENOTDIR || err == EACCES ||
        err == ENAMETOOLONG) {
        return STATIC_ERR_NOT_FOUND;
    }
    return STATIC_ERR_INTERNAL;
}

static_status_t static_open_file(int root_fd, const char *raw_path,
                                 static_file_t *out_file) {
    out_file->fd = -1;
    out_file->size = 0;
    out_file->content_type = "application/octet-stream";

    if (root_fd < 0) {
        return STATIC_ERR_INTERNAL;
    }

    char decoded[STATIC_PATH_MAX_LEN];
    bool trailing_slash = false;
    static_status_t dec = static_decode_path(raw_path, decoded, sizeof(decoded),
                                             &trailing_slash);
    if (dec != STATIC_OK) {
        return dec;
    }

    /* Split decoded path into non-empty components without modifying root_fd */
    const char *segments[128];
    size_t seg_lens[128];
    size_t seg_count = 0;

    const char *p = decoded;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t len = (size_t)(p - start);

        /*
         * Reject '.', '..', and any dot-prefixed component (e.g., .env, .git).
         * Notice this covers both literal and once-decoded traversal attempts.
         */
        if (start[0] == '.') {
            return STATIC_ERR_NOT_FOUND;
        }
        if (seg_count >= sizeof(segments) / sizeof(segments[0])) {
            return STATIC_ERR_NOT_FOUND;
        }
        segments[seg_count] = start;
        seg_lens[seg_count] = len;
        seg_count++;
    }

    /* Root request "/" serves index.html directly from root_fd */
    if (seg_count == 0) {
        return open_index_in_dir(root_fd, out_file);
    }

    int cur_fd = root_fd;
    bool owns_cur = false;
    char seg_buf[STATIC_PATH_MAX_LEN];

    /* Walk intermediate directory components one at a time */
    for (size_t i = 0; i + 1U < seg_count; i++) {
        if (seg_lens[i] >= sizeof(seg_buf)) {
            if (owns_cur) {
                close(cur_fd);
            }
            return STATIC_ERR_NOT_FOUND;
        }
        memcpy(seg_buf, segments[i], seg_lens[i]);
        seg_buf[seg_lens[i]] = '\0';

        int next_fd = openat(cur_fd, seg_buf,
                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (owns_cur) {
            close(cur_fd);
        }
        if (next_fd < 0) {
            return map_open_errno(errno);
        }
        cur_fd = next_fd;
        owns_cur = true;
    }

    /* Open final component without following symlinks and non-blocking for FIFOs */
    size_t last_len = seg_lens[seg_count - 1U];
    if (last_len >= sizeof(seg_buf)) {
        if (owns_cur) {
            close(cur_fd);
        }
        return STATIC_ERR_NOT_FOUND;
    }
    memcpy(seg_buf, segments[seg_count - 1U], last_len);
    seg_buf[last_len] = '\0';

    int final_fd = openat(cur_fd, seg_buf,
                          O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (owns_cur) {
        close(cur_fd);
    }
    if (final_fd < 0) {
        return map_open_errno(errno);
    }

    struct stat st;
    if (fstat(final_fd, &st) != 0) {
        close(final_fd);
        return STATIC_ERR_INTERNAL;
    }

    if (S_ISDIR(st.st_mode)) {
        static_status_t idx_rc = open_index_in_dir(final_fd, out_file);
        close(final_fd);
        return idx_rc;
    }

    if (trailing_slash || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(final_fd);
        return STATIC_ERR_NOT_FOUND;
    }

    out_file->fd = final_fd;
    out_file->size = (uint64_t)st.st_size;
    out_file->content_type = static_mime_type(seg_buf);
    return STATIC_OK;
}
