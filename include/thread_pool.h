#ifndef C_HTTP_SERVER_THREAD_POOL_H
#define C_HTTP_SERVER_THREAD_POOL_H

#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>

/* Queued client connection metadata */
typedef struct {
    int  fd;
    char peer_ip[INET6_ADDRSTRLEN];
} client_job_t;

typedef void (*worker_handler_fn)(void *ctx, int client_fd,
                                  const char *peer_ip);

/*
 * Fixed-size pthread worker pool backed by a bounded FIFO ring buffer.
 *
 * Locking rule: queue_mutex protects ONLY queue state and stopping.
 * It is never held while performing network I/O, disk I/O, or logging.
 *
 * Shutdown policy: thread_pool_destroy() marks stopping = true, wakes all
 * workers, closes any unstarted queued client sockets immediately so shutdown
 * stays bounded, joins every worker thread, and destroys sync primitives.
 */
typedef struct {
    pthread_t        *threads;
    size_t            num_workers;
    size_t            started_workers;

    client_job_t     *queue;
    size_t            capacity;
    size_t            head;
    size_t            tail;
    size_t            count;

    pthread_mutex_t   mutex;
    pthread_cond_t    not_empty;
    bool              mutex_init;
    bool              cond_init;
    bool              stopping;

    worker_handler_fn handler;
    void             *handler_ctx;
} thread_pool_t;

int  thread_pool_init(thread_pool_t *pool, size_t num_workers,
                      size_t queue_capacity, worker_handler_fn handler,
                      void *handler_ctx);

/*
 * Non-blocking enqueue. Returns true if the pool took ownership of client_fd.
 * Returns false if stopping or the queue is full (caller must respond/close).
 */
bool thread_pool_try_enqueue(thread_pool_t *pool, int client_fd,
                             const char *peer_ip);

void thread_pool_destroy(thread_pool_t *pool);

#endif /* C_HTTP_SERVER_THREAD_POOL_H */
