#ifndef C_HTTP_SERVER_SERVER_H
#define C_HTTP_SERVER_SERVER_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "http.h"

/* Validated server startup configuration */
typedef struct {
    const char *bind_addr;
    int         port;
    const char *doc_root;
    int         workers;
    int         queue_capacity;
} server_config_t;

/* Shared immutable/synchronized runtime state passed to workers */
typedef struct {
    int             root_fd;
    int             shutdown_fd;
    pthread_mutex_t log_mutex;
    bool            log_mutex_init;
} server_ctx_t;

/* ---- Networking & monotonic deadline helpers (src/net.c) ---- */

uint64_t net_monotonic_ms(void);
int      net_remaining_ms(uint64_t deadline_ms);
int      net_set_cloexec(int fd);
int      net_set_nonblock(int fd);
bool     net_is_loopback_addr(const struct sockaddr *sa);

/*
 * Create, bind, and listen on the requested numeric/resolved address.
 * Writes the actual bound address string and port to bound_addr/bound_port.
 * Sets *is_loopback so main() can warn when binding externally.
 */
int net_create_listener(const char *bind_addr, int port, int backlog,
                        char *bound_addr, size_t bound_addr_size,
                        int *bound_port, bool *is_loopback);

/*
 * Accept one client connection with SOCK_CLOEXEC | SOCK_NONBLOCK.
 * Returns client fd >= 0, -1 with *would_block = true if interrupted/empty,
 * or -1 with *shutdown = true if shutdown_fd became readable.
 */
int net_accept_client(int listen_fd, int shutdown_fd, char *peer_ip,
                      size_t peer_ip_size, bool *shutdown_signaled);

/*
 * Wait until fd is ready for recv/send or until deadline_ms / shutdown_fd.
 */
http_io_status_t net_recv_some(int fd, int shutdown_fd, uint64_t deadline_ms,
                               uint8_t *buf, size_t len, ssize_t *out_n);

http_io_status_t net_send_all(int fd, int shutdown_fd, uint64_t deadline_ms,
                              const uint8_t *buf, size_t len, size_t *out_sent);

/*
 * Half-close the write side and briefly drain unread peer bytes so the kernel
 * delivers a queued HTTP error response instead of resetting the TCP socket.
 */
void net_graceful_close(int fd, int shutdown_fd, int linger_ms);

/* ---- Connection lifecycle & logging (src/server.c) ---- */

int  server_ctx_init(server_ctx_t *ctx, int root_fd, int shutdown_fd);
void server_ctx_destroy(server_ctx_t *ctx);

/* Worker callback: handle one accepted client connection and close client_fd. */
void server_handle_client(server_ctx_t *ctx, int client_fd,
                          const char *peer_ip);

#endif /* C_HTTP_SERVER_SERVER_H */
