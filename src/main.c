#include "config.h"
#include "server.h"
#include "thread_pool.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Self-pipe write end and flag touched inside async-signal-safe handler */
static volatile sig_atomic_t g_shutdown_requested = 0;
static int g_signal_pipe_wr = -1;

static void handle_signal(int sig) {
    (void)sig;
    g_shutdown_requested = 1;
    if (g_signal_pipe_wr >= 0) {
        int saved_errno = errno;
        const char byte = 's';
        ssize_t ignored = write(g_signal_pipe_wr, &byte, 1);
        (void)ignored;
        errno = saved_errno;
    }
}

static int install_signal_handlers(int pipe_wr_fd) {
    g_signal_pipe_wr = pipe_wr_fd;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    if (sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGTERM, &sa, NULL) != 0) {
        fprintf(stderr, "error: sigaction: %s\n", strerror(errno));
        return -1;
    }

    /* Ignore SIGPIPE as defense-in-depth alongside MSG_NOSIGNAL */
    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    if (sigaction(SIGPIPE, &sa_ign, NULL) != 0) {
        fprintf(stderr, "error: sigaction(SIGPIPE): %s\n", strerror(errno));
        return -1;
    }

    return 0;
}

static bool parse_strict_int(const char *s, int min_val, int max_val, int *out) {
    if (s == NULL || s[0] == '\0') {
        return false;
    }
    /* Reject leading whitespace or '+'/'-' signs */
    if (s[0] < '0' || s[0] > '9') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    long val = strtol(s, &end, 10);
    if (errno != 0 || end == NULL || *end != '\0') {
        return false;
    }
    if (val < (long)min_val || val > (long)max_val) {
        return false;
    }
    *out = (int)val;
    return true;
}

static void print_usage(FILE *stream, const char *prog) {
    fprintf(stream,
            "Usage: %s [--bind ADDRESS] [--port PORT] [--root DIRECTORY]\n"
            "          [--workers COUNT] [--queue COUNT] [--help]\n"
            "\n"
            "Defaults:\n"
            "  --bind     %s (loopback only)\n"
            "  --port     %d (use 0 for an OS-assigned port)\n"
            "  --root     %s\n"
            "  --workers  %d (range: 1..%d)\n"
            "  --queue    %d (range: 1..%d)\n",
            prog, DEFAULT_BIND_ADDR, DEFAULT_PORT, DEFAULT_DOC_ROOT,
            DEFAULT_WORKERS, MAX_WORKERS, DEFAULT_QUEUE_CAPACITY,
            MAX_QUEUE_CAPACITY);
}

static bool parse_cli(int argc, char **argv, server_config_t *cfg,
                      bool *show_help) {
    cfg->bind_addr = DEFAULT_BIND_ADDR;
    cfg->port = DEFAULT_PORT;
    cfg->doc_root = DEFAULT_DOC_ROOT;
    cfg->workers = DEFAULT_WORKERS;
    cfg->queue_capacity = DEFAULT_QUEUE_CAPACITY;
    *show_help = false;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            *show_help = true;
            return true;
        }
        if (strcmp(arg, "--bind") == 0) {
            if (++i >= argc || argv[i][0] == '\0') {
                fprintf(stderr, "error: --bind requires a non-empty address\n");
                return false;
            }
            cfg->bind_addr = argv[i];
        } else if (strcmp(arg, "--port") == 0) {
            if (++i >= argc || !parse_strict_int(argv[i], 0, MAX_PORT_NUMBER,
                                                 &cfg->port)) {
                fprintf(stderr, "error: --port must be an integer in 0..%d\n",
                        MAX_PORT_NUMBER);
                return false;
            }
        } else if (strcmp(arg, "--root") == 0) {
            if (++i >= argc || argv[i][0] == '\0') {
                fprintf(stderr, "error: --root requires a directory path\n");
                return false;
            }
            cfg->doc_root = argv[i];
        } else if (strcmp(arg, "--workers") == 0) {
            if (++i >= argc || !parse_strict_int(argv[i], 1, MAX_WORKERS,
                                                 &cfg->workers)) {
                fprintf(stderr, "error: --workers must be an integer in 1..%d\n",
                        MAX_WORKERS);
                return false;
            }
        } else if (strcmp(arg, "--queue") == 0) {
            if (++i >= argc || !parse_strict_int(argv[i], 1, MAX_QUEUE_CAPACITY,
                                                 &cfg->queue_capacity)) {
                fprintf(stderr, "error: --queue must be an integer in 1..%d\n",
                        MAX_QUEUE_CAPACITY);
                return false;
            }
        } else {
            fprintf(stderr, "error: unknown option: %s\n", arg);
            return false;
        }
    }

    return true;
}

static void worker_dispatch(void *ctx, int client_fd, const char *peer_ip) {
    server_handle_client((server_ctx_t *)ctx, client_fd, peer_ip);
}

int main(int argc, char **argv) {
    server_config_t cfg;
    bool show_help = false;
    if (!parse_cli(argc, argv, &cfg, &show_help)) {
        print_usage(stderr, (argc > 0) ? argv[0] : "httpd");
        return 1;
    }
    if (show_help) {
        print_usage(stdout, (argc > 0) ? argv[0] : "httpd");
        return 0;
    }

    /* Open and retain the document root directory descriptor at startup */
    int root_fd = open(cfg.doc_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        fprintf(stderr, "error: cannot open document root '%s': %s\n",
                cfg.doc_root, strerror(errno));
        return 1;
    }

    int sig_pipe[2] = { -1, -1 };
    if (pipe(sig_pipe) != 0) {
        fprintf(stderr, "error: pipe: %s\n", strerror(errno));
        close(root_fd);
        return 1;
    }
    if (net_set_cloexec(sig_pipe[0]) != 0 || net_set_cloexec(sig_pipe[1]) != 0 ||
        net_set_nonblock(sig_pipe[0]) != 0 || net_set_nonblock(sig_pipe[1]) != 0) {
        fprintf(stderr, "error: configuring shutdown pipe: %s\n",
                strerror(errno));
        close(sig_pipe[0]);
        close(sig_pipe[1]);
        close(root_fd);
        return 1;
    }

    if (install_signal_handlers(sig_pipe[1]) != 0) {
        close(sig_pipe[0]);
        close(sig_pipe[1]);
        close(root_fd);
        return 1;
    }

    char bound_addr[INET6_ADDRSTRLEN];
    int bound_port = 0;
    bool is_loopback = true;
    int listen_fd = net_create_listener(cfg.bind_addr, cfg.port,
                                        DEFAULT_LISTEN_BACKLOG, bound_addr,
                                        sizeof(bound_addr), &bound_port,
                                        &is_loopback);
    if (listen_fd < 0) {
        close(sig_pipe[0]);
        close(sig_pipe[1]);
        close(root_fd);
        return 1;
    }

    server_ctx_t sctx;
    if (server_ctx_init(&sctx, root_fd, sig_pipe[0]) != 0) {
        close(listen_fd);
        close(sig_pipe[0]);
        close(sig_pipe[1]);
        close(root_fd);
        return 1;
    }

    thread_pool_t pool;
    if (thread_pool_init(&pool, (size_t)cfg.workers, (size_t)cfg.queue_capacity,
                         worker_dispatch, &sctx) != 0) {
        server_ctx_destroy(&sctx);
        close(listen_fd);
        close(sig_pipe[0]);
        close(sig_pipe[1]);
        close(root_fd);
        return 1;
    }

    if (!is_loopback) {
        fprintf(stderr,
                "WARNING: binding to non-loopback address %s. "
                "c-http-server is an educational HTTP server and is NOT "
                "hardened for public Internet exposure.\n",
                bound_addr);
        fflush(stderr);
    }

    /* Unambiguous startup line for humans and automated test harnesses */
    if (strchr(bound_addr, ':') != NULL) {
        fprintf(stdout, "LISTENING [%s]:%d\n", bound_addr, bound_port);
    } else {
        fprintf(stdout, "LISTENING %s:%d\n", bound_addr, bound_port);
    }
    fflush(stdout);

    /* Accept loop */
    while (!g_shutdown_requested) {
        char peer_ip[INET6_ADDRSTRLEN];
        bool shutdown_signaled = false;
        int client_fd = net_accept_client(listen_fd, sig_pipe[0], peer_ip,
                                          sizeof(peer_ip), &shutdown_signaled);
        if (shutdown_signaled || g_shutdown_requested) {
            if (client_fd >= 0) {
                close(client_fd);
            }
            break;
        }
        if (client_fd < 0) {
            fprintf(stderr, "error: accept failed: %s\n", strerror(errno));
            continue;
        }

        if (!thread_pool_try_enqueue(&pool, client_fd, peer_ip)) {
            /* Queue full: best-effort 503 and close without growing memory */
            http_send_503_best_effort(client_fd, sig_pipe[0]);
            net_graceful_close(client_fd, sig_pipe[0], 10);
        }
    }

    /* Orderly shutdown: stop accepting, tear down workers, close fds */
    close(listen_fd);
    thread_pool_destroy(&pool);
    server_ctx_destroy(&sctx);
    close(sig_pipe[0]);
    close(sig_pipe[1]);
    close(root_fd);

    fprintf(stdout, "SHUTDOWN complete\n");
    fflush(stdout);
    return 0;
}
