#include "thread_pool.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void *worker_main(void *arg) {
    thread_pool_t *pool = (thread_pool_t *)arg;

    for (;;) {
        int rc = pthread_mutex_lock(&pool->mutex);
        if (rc != 0) {
            fprintf(stderr, "error: pthread_mutex_lock in worker: %s\n",
                    strerror(rc));
            return NULL;
        }

        /* Re-check predicate in a loop to tolerate spurious wakeups */
        while (pool->count == 0 && !pool->stopping) {
            rc = pthread_cond_wait(&pool->not_empty, &pool->mutex);
            if (rc != 0) {
                (void)pthread_mutex_unlock(&pool->mutex);
                fprintf(stderr, "error: pthread_cond_wait in worker: %s\n",
                        strerror(rc));
                return NULL;
            }
        }

        if (pool->stopping && pool->count == 0) {
            (void)pthread_mutex_unlock(&pool->mutex);
            return NULL;
        }

        client_job_t job = pool->queue[pool->head];
        pool->head = (pool->head + 1U) % pool->capacity;
        pool->count--;

        rc = pthread_mutex_unlock(&pool->mutex);
        if (rc != 0) {
            fprintf(stderr, "error: pthread_mutex_unlock in worker: %s\n",
                    strerror(rc));
            close(job.fd);
            return NULL;
        }

        /* Process the connection strictly outside the queue mutex */
        pool->handler(pool->handler_ctx, job.fd, job.peer_ip);
    }
}

int thread_pool_init(thread_pool_t *pool, size_t num_workers,
                     size_t queue_capacity, worker_handler_fn handler,
                     void *handler_ctx) {
    memset(pool, 0, sizeof(*pool));

    if (num_workers == 0 || queue_capacity == 0 || handler == NULL) {
        return -1;
    }

    pool->threads = calloc(num_workers, sizeof(pthread_t));
    pool->queue = calloc(queue_capacity, sizeof(client_job_t));
    if (pool->threads == NULL || pool->queue == NULL) {
        free(pool->threads);
        free(pool->queue);
        memset(pool, 0, sizeof(*pool));
        return -1;
    }

    pool->num_workers = num_workers;
    pool->capacity = queue_capacity;
    pool->handler = handler;
    pool->handler_ctx = handler_ctx;

    int rc = pthread_mutex_init(&pool->mutex, NULL);
    if (rc != 0) {
        fprintf(stderr, "error: pthread_mutex_init: %s\n", strerror(rc));
        goto fail;
    }
    pool->mutex_init = true;

    rc = pthread_cond_init(&pool->not_empty, NULL);
    if (rc != 0) {
        fprintf(stderr, "error: pthread_cond_init: %s\n", strerror(rc));
        goto fail;
    }
    pool->cond_init = true;

    for (size_t i = 0; i < num_workers; i++) {
        rc = pthread_create(&pool->threads[i], NULL, worker_main, pool);
        if (rc != 0) {
            fprintf(stderr, "error: pthread_create(%zu): %s\n",
                    i, strerror(rc));
            goto fail;
        }
        pool->started_workers++;
    }

    return 0;

fail:
    thread_pool_destroy(pool);
    return -1;
}

bool thread_pool_try_enqueue(thread_pool_t *pool, int client_fd,
                             const char *peer_ip) {
    int rc = pthread_mutex_lock(&pool->mutex);
    if (rc != 0) {
        fprintf(stderr, "error: pthread_mutex_lock in enqueue: %s\n",
                strerror(rc));
        return false;
    }

    bool ok = false;
    if (!pool->stopping && pool->count < pool->capacity) {
        client_job_t *slot = &pool->queue[pool->tail];
        slot->fd = client_fd;
        if (peer_ip != NULL) {
            int n = snprintf(slot->peer_ip, sizeof(slot->peer_ip), "%s", peer_ip);
            if (n < 0 || (size_t)n >= sizeof(slot->peer_ip)) {
                (void)snprintf(slot->peer_ip, sizeof(slot->peer_ip), "unknown");
            }
        } else {
            (void)snprintf(slot->peer_ip, sizeof(slot->peer_ip), "unknown");
        }
        pool->tail = (pool->tail + 1U) % pool->capacity;
        pool->count++;
        ok = true;

        int sig_rc = pthread_cond_signal(&pool->not_empty);
        if (sig_rc != 0) {
            fprintf(stderr, "error: pthread_cond_signal: %s\n", strerror(sig_rc));
        }
    }

    int ul_rc = pthread_mutex_unlock(&pool->mutex);
    if (ul_rc != 0) {
        fprintf(stderr, "error: pthread_mutex_unlock in enqueue: %s\n",
                strerror(ul_rc));
    }

    return ok;
}

void thread_pool_destroy(thread_pool_t *pool) {
    if (pool == NULL) {
        return;
    }

    if (pool->mutex_init) {
        int rc = pthread_mutex_lock(&pool->mutex);
        if (rc == 0) {
            pool->stopping = true;

            /*
             * Close any queued, unstarted client sockets so shutdown completes
             * promptly without draining an arbitrary backlog of idle clients.
             */
            while (pool->count > 0) {
                int fd = pool->queue[pool->head].fd;
                pool->head = (pool->head + 1U) % pool->capacity;
                pool->count--;
                if (fd >= 0) {
                    close(fd);
                }
            }

            if (pool->cond_init) {
                int bc = pthread_cond_broadcast(&pool->not_empty);
                if (bc != 0) {
                    fprintf(stderr, "error: pthread_cond_broadcast: %s\n",
                            strerror(bc));
                }
            }
            (void)pthread_mutex_unlock(&pool->mutex);
        } else {
            fprintf(stderr, "error: pthread_mutex_lock in destroy: %s\n",
                    strerror(rc));
        }
    }

    for (size_t i = 0; i < pool->started_workers; i++) {
        int rc = pthread_join(pool->threads[i], NULL);
        if (rc != 0) {
            fprintf(stderr, "error: pthread_join(%zu): %s\n", i, strerror(rc));
        }
    }

    if (pool->cond_init) {
        int rc = pthread_cond_destroy(&pool->not_empty);
        if (rc != 0) {
            fprintf(stderr, "error: pthread_cond_destroy: %s\n", strerror(rc));
        }
    }
    if (pool->mutex_init) {
        int rc = pthread_mutex_destroy(&pool->mutex);
        if (rc != 0) {
            fprintf(stderr, "error: pthread_mutex_destroy: %s\n", strerror(rc));
        }
    }

    free(pool->threads);
    free(pool->queue);
    memset(pool, 0, sizeof(*pool));
}
