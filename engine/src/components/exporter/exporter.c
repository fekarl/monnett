#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "exporter.h"

static uint64_t clock_ns(clockid_t id)
{
    struct timespec ts;

    clock_gettime(id, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int make_addr(struct sockaddr_un *sa, const char *path)
{
    memset(sa, 0, sizeof *sa);
    sa->sun_family = AF_UNIX;
    if (strlen(path) >= sizeof sa->sun_path)
        return -1;
    memcpy(sa->sun_path, path, strlen(path) + 1);
    return 0;
}

static error_code_mt clear_stale(const struct sockaddr_un *sa,
                                 error_info_mt *einf)
{
    struct stat st;
    int fd, rc;

    if (lstat(sa->sun_path, &st) != 0)
        return errno == ENOENT
                   ? ERR_OK
                   : error_fail(einf, ERR_SOCKET, sa->sun_path, strerror(errno));
    if (!S_ISSOCK(st.st_mode))
        return error_fail(einf, ERR_SOCKET, sa->sun_path,
                          "exists and is not a socket");

    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return error_fail(einf, ERR_SOCKET, "socket", strerror(errno));
    rc = connect(fd, (const struct sockaddr *)sa, sizeof *sa);
    close(fd);
    if (rc == 0)
        return error_fail(einf, ERR_SOCKET, sa->sun_path,
                          "another engine is listening");
    if (unlink(sa->sun_path) != 0)
        return error_fail(einf, ERR_SOCKET, sa->sun_path, strerror(errno));
    return ERR_OK;
}

static void give_to_sudo_user(const char *path)
{
    const char *uid = getenv("SUDO_UID");
    const char *gid = getenv("SUDO_GID");
    char *end;
    long u, g;

    if (geteuid() != 0 || uid == NULL || gid == NULL)
        return;
    u = strtol(uid, &end, 10);
    if (*end != '\0' || u <= 0)
        return;
    g = strtol(gid, &end, 10);
    if (*end != '\0' || g < 0)
        return;
    if (chown(path, (uid_t)u, (gid_t)g) != 0)
        fprintf(stderr, "monnett: warning: %s: chown: %s\n", path,
                strerror(errno));
}

error_code_mt exp_open(exporter_mt *exp, const char *path, uint32_t slots,
                       error_info_mt *einf)
{
    struct sockaddr_un sa;
    error_code_mt rc;
    mode_t old;
    int fd;

    memset(exp, 0, sizeof *exp);
    exp->listen_fd = -1;
    exp->client_fd = -1;
    if (make_addr(&sa, path) != 0)
        return error_fail(einf, ERR_SOCKET, path, "path too long");

    if ((rc = expq_init(&exp->queue, slots, einf)) != ERR_OK)
        return rc;
    exp->out = malloc(EXP_OUT_SIZE);
    if (exp->out == NULL) {
        exp_close(exp);
        return error_fail(einf, ERR_NOMEM, "exp_open", strerror(errno));
    }

    if ((rc = clear_stale(&sa, einf)) != ERR_OK) {
        exp_close(exp);
        return rc;
    }
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        exp_close(exp);
        return error_fail(einf, ERR_SOCKET, "socket", strerror(errno));
    }
    old = umask(0177);
    if (bind(fd, (const struct sockaddr *)&sa, sizeof sa) != 0) {
        umask(old);
        close(fd);
        exp_close(exp);
        return error_fail(einf, ERR_SOCKET, path, strerror(errno));
    }
    umask(old);
    memcpy(exp->path, sa.sun_path, sizeof exp->path);
    exp->listen_fd = fd;
    give_to_sudo_user(path);

    if (listen(fd, 4) != 0) {
        rc = error_fail(einf, ERR_SOCKET, "listen", strerror(errno));
        exp_close(exp);
        return rc;
    }
    return ERR_OK;
}

static void drop_client(exporter_mt *exp)
{
    if (exp->client_fd >= 0)
        close(exp->client_fd);
    exp->client_fd = -1;
    exp->out_len = 0;
    exp->out_off = 0;
}

static int peer_gone(int fd)
{
    char c;

    return recv(fd, &c, 1, MSG_PEEK | MSG_DONTWAIT) == 0;
}

static void take_client(exporter_mt *exp, int fd)
{
    if (peer_gone(fd)) {
        close(fd);
        return;
    }
    if (exp->client_fd >= 0 && peer_gone(exp->client_fd))
        drop_client(exp);
    if (exp->client_fd >= 0) {
        close(fd);
        return;
    }
    exp->client_fd = fd;
    exp->out_len = 0;
    exp->out_off = 0;
    atomic_fetch_add(&exp->counters.clients, 1);
}

static void accept_clients(exporter_mt *exp)
{
    int fd;

    if (exp->listen_fd < 0)
        return;
    while ((fd = accept4(exp->listen_fd, NULL, NULL,
                         SOCK_NONBLOCK | SOCK_CLOEXEC)) >= 0)
        take_client(exp, fd);
}

int exp_wait_client(exporter_mt *exp, int timeout_ms)
{
    struct pollfd p = {.fd = exp->listen_fd, .events = POLLIN};
    int rc;

    if (exp->client_fd >= 0)
        return 1;
    rc = poll(&p, 1, timeout_ms);
    if (rc < 0)
        return errno == EINTR ? 0 : -1;
    if (rc > 0)
        accept_clients(exp);
    return exp->client_fd >= 0;
}

static void flush_out(exporter_mt *exp)
{
    while (exp->client_fd >= 0 && exp->out_off < exp->out_len) {
        ssize_t n = send(exp->client_fd, exp->out + exp->out_off,
                         exp->out_len - exp->out_off,
                         MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) {
            exp->out_off += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return;
        } else {
            drop_client(exp);
            return;
        }
    }
    exp->out_len = 0;
    exp->out_off = 0;
}

static void append_line(exporter_mt *exp, size_t n)
{
    if (exp->client_fd < 0 || n == 0) {
        atomic_fetch_add(&exp->counters.unsent, 1);
        return;
    }
    exp->line[n++] = '\n';
    if (EXP_OUT_SIZE - exp->out_len < n && exp->out_off > 0) {
        memmove(exp->out, exp->out + exp->out_off,
                exp->out_len - exp->out_off);
        exp->out_len -= exp->out_off;
        exp->out_off = 0;
    }
    if (EXP_OUT_SIZE - exp->out_len < n) {
        atomic_fetch_add(&exp->counters.unsent, 1);
        return;
    }
    memcpy(exp->out + exp->out_len, exp->line, n);
    exp->out_len += n;
    atomic_fetch_add(&exp->counters.sent, 1);
}

static void send_msg(exporter_mt *exp, const exp_msg_mt *m)
{
    jw_mt w;

    if (exp->client_fd < 0) {
        atomic_fetch_add(&exp->counters.unsent, 1);
        return;
    }
    jw_init(&w, exp->line, EXP_LINE_MAX - 1);
    append_line(exp, exp_format(&w, m));
}

void exp_snapshot(exporter_mt *exp, uint64_t *sent, uint64_t *q_drop,
                  uint64_t *unsent, uint64_t *clients)
{
    *sent = atomic_load(&exp->counters.sent);
    *q_drop = atomic_load(&exp->queue.drops);
    *unsent = atomic_load(&exp->counters.unsent);
    *clients = atomic_load(&exp->counters.clients);
}

static void send_stats(exporter_thread_args_mt *args)
{
    exporter_mt *exp = args->exp;
    exp_stats_mt s;
    jw_mt w;

    if (exp->client_fd < 0)
        return;
    memset(&s, 0, sizeof s);
    if (args->stats != NULL)
        args->stats(args->stats_ctx, &s);
    exp_snapshot(exp, &s.sent, &s.q_drop, &s.unsent, &s.clients);
    jw_init(&w, exp->line, EXP_LINE_MAX - 1);
    append_line(exp, exp_format_stats(&w, clock_ns(CLOCK_REALTIME), &s));
}

static void final_flush(exporter_mt *exp)
{
    uint64_t end = clock_ns(CLOCK_MONOTONIC) + EXP_FLUSH_MS * 1000000ull;

    flush_out(exp);
    while (exp->client_fd >= 0 && exp->out_len > exp->out_off) {
        uint64_t now = clock_ns(CLOCK_MONOTONIC);
        struct pollfd p = {.fd = exp->client_fd, .events = POLLOUT};

        if (now >= end)
            break;
        if (poll(&p, 1, (int)((end - now) / 1000000ull) + 1) < 0 &&
            errno != EINTR)
            break;
        flush_out(exp);
    }
}

static void idle_wait(exporter_mt *exp)
{
    struct pollfd p[2];
    nfds_t n = 0;

    if (exp->listen_fd >= 0)
        p[n++] = (struct pollfd){.fd = exp->listen_fd, .events = POLLIN};
    if (exp->client_fd >= 0 && exp->out_len > exp->out_off)
        p[n++] = (struct pollfd){.fd = exp->client_fd, .events = POLLOUT};
    (void)poll(p, n, EXP_IDLE_MS);
}

static void exporter_loop(exporter_thread_args_mt *args)
{
    exporter_mt *exp = args->exp;
    uint64_t next_stats = clock_ns(CLOCK_MONOTONIC) + EXP_STATS_NS;

    for (;;) {
        exp_msg_mt *m;
        uint32_t n = 0;

        accept_clients(exp);
        while (n < args->batch && (m = expq_peek(&exp->queue)) != NULL) {
            send_msg(exp, m);
            expq_release(&exp->queue);
            n++;
        }
        flush_out(exp);
        if (n == 0)
            idle_wait(exp);

        uint64_t now = clock_ns(CLOCK_MONOTONIC);
        if (now >= next_stats) {
            send_stats(args);
            next_stats = now + EXP_STATS_NS;
        }
        if (atomic_load(args->producer_done) && expq_count(&exp->queue) == 0)
            break;
    }
    send_stats(args);
    final_flush(exp);
    drop_client(exp);
}

void *exporter_thread(void *arg)
{
    exporter_thread_args_mt *args = arg;

    if (scheduler_set_batch(&args->einf) != ERR_OK ||
        scheduler_drop_caps(&args->einf) != ERR_OK) {
        scheduler_report(args->startup, &args->einf);
        atomic_store(&args->exp->done, 1);
        return NULL;
    }
    scheduler_report(args->startup, NULL);

    exporter_loop(args);

    atomic_store(&args->exp->done, 1);
    return NULL;
}

void exp_close(exporter_mt *exp)
{
    if (exp->client_fd >= 0)
        close(exp->client_fd);
    exp->client_fd = -1;
    if (exp->listen_fd >= 0) {
        close(exp->listen_fd);
        if (exp->path[0] != '\0')
            unlink(exp->path);
    }
    exp->listen_fd = -1;
    exp->path[0] = '\0';
    free(exp->out);
    exp->out = NULL;
    expq_destroy(&exp->queue);
}
