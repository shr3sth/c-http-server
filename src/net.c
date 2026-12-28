/* _GNU_SOURCE is scoped to net.c solely for Linux accept4(2) */
#define _GNU_SOURCE

#include "server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

uint64_t net_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int net_remaining_ms(uint64_t deadline_ms) {
    uint64_t now = net_monotonic_ms();
    if (now >= deadline_ms) {
        return 0;
    }
    uint64_t diff = deadline_ms - now;
    if (diff > (uint64_t)INT_MAX) {
        return INT_MAX;
    }
    return (int)diff;
}

int net_set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

int net_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

bool net_is_loopback_addr(const struct sockaddr *sa) {
    if (sa == NULL) {
        return false;
    }
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        uint32_t host_addr = ntohl(sin->sin_addr.s_addr);
        return (host_addr >> 24) == 127U;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        if (IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr)) {
            return true;
        }
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            return sin6->sin6_addr.s6_addr[12] == 127U;
        }
    }
    return false;
}

static void format_sockaddr_ip(const struct sockaddr *sa, char *out,
                               size_t out_size) {
    if (out_size == 0) {
        return;
    }
    out[0] = '\0';
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        if (inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)out_size) != NULL) {
            return;
        }
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, out, (socklen_t)out_size) != NULL) {
            return;
        }
    }
    (void)snprintf(out, out_size, "unknown");
}

int net_create_listener(const char *bind_addr, int port, int backlog,
                        char *bound_addr, size_t bound_addr_size,
                        int *bound_port, bool *is_loopback) {
    char port_str[16];
    int n = snprintf(port_str, sizeof(port_str), "%d", port);
    if (n < 0 || (size_t)n >= sizeof(port_str)) {
        return -1;
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;

    struct addrinfo *res = NULL;
    int gai_err = getaddrinfo(bind_addr, port_str, &hints, &res);
    if (gai_err != 0) {
        /* Fallback allows hostnames like "localhost" if explicitly requested */
        hints.ai_flags = AI_NUMERICSERV;
        gai_err = getaddrinfo(bind_addr, port_str, &hints, &res);
        if (gai_err != 0) {
            fprintf(stderr, "error: getaddrinfo(%s, %s): %s\n",
                    bind_addr, port_str, gai_strerror(gai_err));
            return -1;
        }
    }

    int listen_fd = -1;
    int last_errno = 0;

    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC,
                        ai->ai_protocol);
        if (fd < 0) {
            if (errno == EINVAL) {
                fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
                if (fd >= 0 && net_set_cloexec(fd) != 0) {
                    last_errno = errno;
                    close(fd);
                    continue;
                }
            }
            if (fd < 0) {
                last_errno = errno;
                continue;
            }
        }

        int one = 1;
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0) {
            last_errno = errno;
            close(fd);
            continue;
        }

        if (ai->ai_family == AF_INET6) {
            /* Keep IPv6 listener explicit so IPv4/IPv6 semantics are clear */
            (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
        }

        if (bind(fd, ai->ai_addr, ai->ai_addrlen) != 0) {
            last_errno = errno;
            close(fd);
            continue;
        }

        if (listen(fd, backlog) != 0) {
            last_errno = errno;
            close(fd);
            continue;
        }

        if (net_set_nonblock(fd) != 0) {
            last_errno = errno;
            close(fd);
            continue;
        }

        listen_fd = fd;
        break;
    }

    freeaddrinfo(res);

    if (listen_fd < 0) {
        fprintf(stderr, "error: failed to bind/listen on %s:%d: %s\n",
                bind_addr, port, strerror(last_errno != 0 ? last_errno : EADDRNOTAVAIL));
        return -1;
    }

    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    if (getsockname(listen_fd, (struct sockaddr *)&ss, &slen) != 0) {
        fprintf(stderr, "error: getsockname: %s\n", strerror(errno));
        close(listen_fd);
        return -1;
    }

    format_sockaddr_ip((struct sockaddr *)&ss, bound_addr, bound_addr_size);
    if (ss.ss_family == AF_INET) {
        *bound_port = (int)ntohs(((struct sockaddr_in *)&ss)->sin_port);
    } else if (ss.ss_family == AF_INET6) {
        *bound_port = (int)ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
    } else {
        *bound_port = port;
    }
    *is_loopback = net_is_loopback_addr((struct sockaddr *)&ss);

    return listen_fd;
}

int net_accept_client(int listen_fd, int shutdown_fd, char *peer_ip,
                      size_t peer_ip_size, bool *shutdown_signaled) {
    if (shutdown_signaled != NULL) {
        *shutdown_signaled = false;
    }

    for (;;) {
        struct pollfd fds[2];
        fds[0].fd = listen_fd;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        fds[1].fd = shutdown_fd;
        fds[1].events = POLLIN;
        fds[1].revents = 0;

        int pr = poll(fds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }

        if ((fds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (shutdown_signaled != NULL) {
                *shutdown_signaled = true;
            }
            return -1;
        }

        if ((fds[0].revents & POLLIN) == 0) {
            continue;
        }

        struct sockaddr_storage ss;
        socklen_t slen = sizeof(ss);
        int client_fd = accept4(listen_fd, (struct sockaddr *)&ss, &slen,
                                SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (client_fd < 0 && errno == ENOSYS) {
            client_fd = accept(listen_fd, (struct sockaddr *)&ss, &slen);
            if (client_fd >= 0 &&
                (net_set_cloexec(client_fd) != 0 ||
                 net_set_nonblock(client_fd) != 0)) {
                close(client_fd);
                return -1;
            }
        }

        if (client_fd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK ||
                errno == ECONNABORTED) {
                continue;
            }
            return -1;
        }

        if (peer_ip != NULL && peer_ip_size > 0) {
            format_sockaddr_ip((struct sockaddr *)&ss, peer_ip, peer_ip_size);
        }
        return client_fd;
    }
}

static http_io_status_t wait_for_fd(int fd, short events, int shutdown_fd,
                                    uint64_t deadline_ms) {
    for (;;) {
        int remaining = net_remaining_ms(deadline_ms);
        if (remaining <= 0) {
            return HTTP_IO_TIMEOUT;
        }

        struct pollfd fds[2];
        nfds_t nfds = 1;
        fds[0].fd = fd;
        fds[0].events = events;
        fds[0].revents = 0;

        if (shutdown_fd >= 0) {
            fds[1].fd = shutdown_fd;
            fds[1].events = POLLIN;
            fds[1].revents = 0;
            nfds = 2;
        }

        int pr = poll(fds, nfds, remaining);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return HTTP_IO_ERROR;
        }
        if (pr == 0) {
            return HTTP_IO_TIMEOUT;
        }
        if (nfds == 2 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            return HTTP_IO_SHUTDOWN;
        }
        if ((fds[0].revents & (events | POLLHUP | POLLERR | POLLNVAL)) != 0) {
            return HTTP_IO_OK;
        }
    }
}

http_io_status_t net_recv_some(int fd, int shutdown_fd, uint64_t deadline_ms,
                               uint8_t *buf, size_t len, ssize_t *out_n) {
    *out_n = -1;
    if (len == 0) {
        *out_n = 0;
        return HTTP_IO_OK;
    }

    for (;;) {
        ssize_t n = recv(fd, buf, len, 0);
        if (n > 0) {
            *out_n = n;
            return HTTP_IO_OK;
        }
        if (n == 0) {
            *out_n = 0;
            return HTTP_IO_EOF;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            http_io_status_t w = wait_for_fd(fd, POLLIN, shutdown_fd, deadline_ms);
            if (w != HTTP_IO_OK) {
                return w;
            }
            continue;
        }
        return HTTP_IO_ERROR;
    }
}

http_io_status_t net_send_all(int fd, int shutdown_fd, uint64_t deadline_ms,
                              const uint8_t *buf, size_t len, size_t *out_sent) {
    size_t total = 0;
    while (total < len) {
        ssize_t n = send(fd, buf + total, len - total, MSG_NOSIGNAL);
        if (n > 0) {
            total += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            http_io_status_t w = wait_for_fd(fd, POLLOUT, shutdown_fd, deadline_ms);
            if (w != HTTP_IO_OK) {
                if (out_sent != NULL) {
                    *out_sent = total;
                }
                return w;
            }
            continue;
        }
        if (out_sent != NULL) {
            *out_sent = total;
        }
        return HTTP_IO_ERROR;
    }

    if (out_sent != NULL) {
        *out_sent = total;
    }
    return HTTP_IO_OK;
}

void net_graceful_close(int fd, int shutdown_fd, int linger_ms) {
    /* Signal clean end-of-response (TCP FIN) before discarding unread input */
    (void)shutdown(fd, SHUT_WR);

    if (linger_ms > 0) {
        uint64_t deadline = net_monotonic_ms() + (uint64_t)linger_ms;
        uint8_t trash[4096];
        size_t drained = 0;
        const size_t max_drain = 64U * 1024U;

        while (drained < max_drain) {
            ssize_t n = recv(fd, trash, sizeof(trash), 0);
            if (n > 0) {
                drained += (size_t)n;
                continue;
            }
            if (n == 0) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                break;
            }
            http_io_status_t w = wait_for_fd(fd, POLLIN, shutdown_fd, deadline);
            if (w != HTTP_IO_OK) {
                break;
            }
        }
    }

    close(fd);
}
