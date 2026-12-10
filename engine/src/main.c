#include <errno.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "capturer.h"
#include "config.h"
#include "errors.h"
#include "exporter.h"
#include "flow.h"
#include "parser.h"
#include "pktring.h"
#include "scheduler.h"

#define STARTUP_TIMEOUT_MS 2000
#define US_TO_NS(us) ((uint64_t)(us) * 1000u)

typedef struct engine {
    engine_config_mt cfg;
    capture_mt cap;
    pkt_pool_mt pool;
    pkt_ring_mt ready;
    parser_mt prs;
    flow_table_mt flows;
    exporter_mt exp;
    scheduler_startup_mt startup;
    capture_thread_args_mt cap_args;
    parser_thread_args_mt prs_args;
    exporter_thread_args_mt exp_args;
    pthread_t cap_thread;
    pthread_t prs_thread;
    pthread_t exp_thread;
    error_info_mt einf;
} engine_mt;

static void usage(FILE *f, const char *prog) {
    fprintf(f,
            "usage: %s [--config FILE] [-i SOURCE] [-f FILTER] [-d] [-s] [-w]\n"
            "  -c, --config FILE   settings file (default: %s)\n"
            "  -i, --source SRC    interface\n"
            "  -f, --filter EXPR   BPF filter\n"
            "  -d, --dump          one line per packet\n"
            "  -s, --stats         print counters every second\n"
            "  -w, --wait          wait for the analyzer before capturing\n"
            "  -h, --help          please help me\n",
            prog, DEFAULT_CONFIG);
}

static const char *option_name(char **argv, int opt) {
    static char shortopt[3] = {'-', 0, 0};

    if (opt == 0 || strncmp(argv[optind - 1], "--", 2) == 0)
        return argv[optind - 1];
    shortopt[1] = (char)opt;
    return shortopt;
}

static error_code_mt parse_args(int argc, char **argv,
                                cli_opts_mt *opts, error_info_mt *einf) {
    static const struct option longopts[] = {
        {"config", required_argument, NULL, 'c'},
        {"source", required_argument, NULL, 'i'},
        {"filter", required_argument, NULL, 'f'},
        {"dump", no_argument, NULL, 'd'},
        {"stats", no_argument, NULL, 's'},
        {"wait", no_argument, NULL, 'w'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}};

    memset(opts, 0, sizeof *opts);
    opterr = 0;

    int opt;
    while ((opt = getopt_long(argc, argv, ":c:i:f:dswh", longopts, NULL)) != -1) {
        switch (opt) {
        case 'c':
            opts->config = optarg;
            break;
        case 'i':
            opts->source = optarg;
            break;
        case 'f':
            opts->filter = optarg;
            break;
        case 'd':
            opts->dump = 1;
            break;
        case 's':
            opts->stats = 1;
            break;
        case 'w':
            opts->wait = 1;
            break;
        case 'h':
            opts->help = 1;
            break;
        case ':':
            return error_fail(einf, ERR_ARGS, option_name(argv, optopt),
                              "expected a value");
        default:
            return error_fail(einf, ERR_ARGS, option_name(argv, optopt),
                              "unknown option");
        }
    }
    if (optind < argc)
        return error_fail(einf, ERR_ARGS, argv[optind], "unexpected argument");
    return ERR_OK;
}

static void setup_signals(sigset_t *set) {
    sigemptyset(set);
    sigaddset(set, SIGINT);
    sigaddset(set, SIGTERM);
    pthread_sigmask(SIG_BLOCK, set, NULL);
}

#define STAT_W 15

static void put_stat(const char *name, uint64_t v) {
    int n = printf("%s=%llu", name, (unsigned long long)v);

    printf("%*s", n < STAT_W ? STAT_W - n : 1, "");
}

static void print_stats(engine_mt *eng, const char *when) {
    cap_stats_mt s;
    prs_stats_mt p;
    flow_stats_mt f;
    uint64_t sent, q_drop, unsent, clients;
    cap_snapshot(&eng->cap, &s);
    parser_snapshot(&eng->prs, &p);
    flow_snapshot(&eng->flows, &f);
    exp_snapshot(&eng->exp, &sent, &q_drop, &unsent, &clients);
    if (when)
        printf("%s\n", when);
    put_stat("captured", s.captured);
    put_stat("bytes", s.bytes);
    put_stat("engine_drop", s.engine_drop);
    put_stat("truncated", s.truncated);
    put_stat("k_recv", s.k_recv);
    put_stat("k_drop", s.k_drop);
    put_stat("k_ifdrop", s.k_ifdrop);
    put_stat("parsed", p.parsed);
    put_stat("malformed", p.malformed);
    put_stat("app_bad", p.app_bad);
    put_stat("other", p.other);
    put_stat("frag", p.frag);
    put_stat("events", p.events);
    put_stat("flows", f.active);
    put_stat("flows_out", f.exported);
    put_stat("evicted", f.evicted);
    put_stat("sent", sent);
    put_stat("q_drop", q_drop);
    put_stat("unsent", unsent);
    putchar('\n');
    fflush(stdout);
}

static int wait_for_stop(engine_mt *eng, const sigset_t *sigs) {
    const struct timespec one_second = {.tv_sec = 1, .tv_nsec = 0};

    for (;;) {
        int sig = sigtimedwait(sigs, NULL, &one_second);
        if (sig == SIGINT || sig == SIGTERM) {
            cap_stop(&eng->cap);
            return sig;
        }
        if (sig < 0 && errno == EINTR)
            continue;

        if (!eng->cfg.is_file && eng->cfg.stats)
            print_stats(eng, NULL);
        if (atomic_load(&eng->prs.done))
            return 0;
    }
}

static int exit_code(const engine_mt *eng) { return (int)eng->einf.code; }

static error_code_mt load_config(engine_mt *eng,
                                 const cli_opts_mt *opts) {
    const char *path = opts->config ? opts->config : DEFAULT_CONFIG;
    int required = (opts->config != NULL);

    config_defaults(&eng->cfg);
    if (config_check_perms(path, &eng->einf) != ERR_OK)
        return eng->einf.code;
    if (config_load(&eng->cfg, path, required, &eng->einf) != ERR_OK)
        return eng->einf.code;
    if (config_apply_args(&eng->cfg, opts, &eng->einf) != ERR_OK)
        return eng->einf.code;
    if (config_validate(&eng->cfg, &eng->einf) != ERR_OK)
        return eng->einf.code;
    config_print(&eng->cfg, eng->cfg.file_loaded ? path : NULL);
    return ERR_OK;
}

static int start_parser(engine_mt *eng) {
    eng->prs_args = (parser_thread_args_mt){
        .prs = &eng->prs,
        .pool = &eng->pool,
        .ready = &eng->ready,
        .startup = &eng->startup,
        .runtime_ns = US_TO_NS(eng->cfg.prs_runtime_us),
        .deadline_ns = US_TO_NS(eng->cfg.cap_period_us),
        .period_ns = US_TO_NS(eng->cfg.cap_period_us),
        .batch = eng->cfg.prs_batch,
    };

    int rc =
        pthread_create(&eng->prs_thread, NULL, parser_thread, &eng->prs_args);
    if (rc != 0) {
        errno = rc;
        error_fail(&eng->einf, ERR_THREAD, "parser thread", strerror(rc));
        return -1;
    }
    return 0;
}

static int start_capture(engine_mt *eng) {
    eng->cap_args = (capture_thread_args_mt){
        .cap = &eng->cap,
        .pool = &eng->pool,
        .ready = &eng->ready,
        .startup = &eng->startup,
        .runtime_ns = US_TO_NS(eng->cfg.cap_runtime_us),
        .deadline_ns = US_TO_NS(eng->cfg.cap_deadline_us),
        .period_ns = US_TO_NS(eng->cfg.cap_period_us),
    };

    int rc =
        pthread_create(&eng->cap_thread, NULL, capture_thread, &eng->cap_args);
    if (rc != 0) {
        errno = rc;
        error_fail(&eng->einf, ERR_THREAD, "capture thread", strerror(rc));
        return -1;
    }
    return 0;
}

static void fill_stats(void *ctx, exp_stats_mt *out) {
    engine_mt *eng = ctx;
    cap_stats_mt s;
    prs_stats_mt p;
    flow_stats_mt f;

    cap_snapshot(&eng->cap, &s);
    parser_snapshot(&eng->prs, &p);
    flow_snapshot(&eng->flows, &f);
    out->captured = s.captured;
    out->bytes = s.bytes;
    out->engine_drop = s.engine_drop;
    out->truncated = s.truncated;
    out->k_recv = s.k_recv;
    out->k_drop = s.k_drop;
    out->k_ifdrop = s.k_ifdrop;
    out->parsed = p.parsed;
    out->malformed = p.malformed;
    out->app_bad = p.app_bad;
    out->other = p.other;
    out->frag = p.frag;
    out->events = p.events;
    out->flows = f.active;
    out->flows_out = f.exported;
    out->evicted = f.evicted;
}

static int start_exporter(engine_mt *eng) {
    eng->exp_args = (exporter_thread_args_mt){
        .exp = &eng->exp,
        .startup = &eng->startup,
        .producer_done = &eng->prs.done,
        .stats = fill_stats,
        .stats_ctx = eng,
        .batch = eng->cfg.exp_batch,
    };

    int rc =
        pthread_create(&eng->exp_thread, NULL, exporter_thread, &eng->exp_args);
    if (rc != 0) {
        errno = rc;
        error_fail(&eng->einf, ERR_THREAD, "exporter thread", strerror(rc));
        return -1;
    }
    return 0;
}

static void keep_thread_error(engine_mt *eng, const error_info_mt *einf) {
    if (eng->einf.code == ERR_OK && einf->code != ERR_OK)
        eng->einf = *einf;
}

static void run_threads(engine_mt *eng, const sigset_t *sigs) {
    scheduler_startup_init(&eng->startup, 3);
    parser_init(&eng->prs, eng->cap.linktype, eng->cfg.dump, &eng->flows,
                &eng->exp.queue, !eng->cfg.is_file);

    if (start_parser(eng) != 0) {
        scheduler_startup_destroy(&eng->startup);
        return;
    }
    if (start_capture(eng) != 0) {
        ring_close(&eng->ready);
        pthread_join(eng->prs_thread, NULL);
        scheduler_startup_destroy(&eng->startup);
        return;
    }
    if (start_exporter(eng) != 0) {
        cap_stop(&eng->cap);
        pthread_join(eng->cap_thread, NULL);
        pthread_join(eng->prs_thread, NULL);
        scheduler_startup_destroy(&eng->startup);
        return;
    }

    if (scheduler_wait_all(&eng->startup, STARTUP_TIMEOUT_MS, &eng->einf) !=
        ERR_OK ||
        scheduler_drop_caps(&eng->einf) != ERR_OK) {
        cap_stop(&eng->cap);
    } else {
        int sig = wait_for_stop(eng, sigs);
        if (sig)
            fprintf(stderr, "monnett: %s, stopping\n",
                    sig == SIGINT ? "SIGINT" : "SIGTERM");
    }

    pthread_join(eng->cap_thread, NULL);
    pthread_join(eng->prs_thread, NULL);
    pthread_join(eng->exp_thread, NULL);
    keep_thread_error(eng, &eng->cap_args.einf);
    keep_thread_error(eng, &eng->prs_args.einf);
    keep_thread_error(eng, &eng->exp_args.einf);
    print_stats(eng, "[end]");
    scheduler_startup_destroy(&eng->startup);
}

static int wait_analyzer(engine_mt *eng, const sigset_t *sigs) {
    const struct timespec zero = {.tv_sec = 0, .tv_nsec = 0};

    fprintf(stderr, "monnett: waiting for the analyzer on %s\n",
            eng->cfg.socket);
    for (;;) {
        int rc = exp_wait_client(&eng->exp, 200);
        if (rc > 0)
            return 0;
        if (rc < 0) {
            error_fail(&eng->einf, ERR_SOCKET, "accept", strerror(errno));
            return -1;
        }
        int sig = sigtimedwait(sigs, NULL, &zero);
        if (sig == SIGINT || sig == SIGTERM)
            return 1;
    }
}

static void run_with_socket(engine_mt *eng) {
    sigset_t sigs;

    if (exp_open(&eng->exp, eng->cfg.socket, eng->cfg.export_slots,
                 &eng->einf) != ERR_OK)
        return;
    setup_signals(&sigs);
    if (!eng->cfg.wait || wait_analyzer(eng, &sigs) == 0)
        run_threads(eng, &sigs);
    exp_close(&eng->exp);
}

static void run_engine(engine_mt *eng) {
    if (cap_open(&eng->cap, &eng->cfg, &eng->einf) != ERR_OK)
        return;

    if (pool_init(&eng->pool, eng->cfg.pool_slots, &eng->einf) == ERR_OK) {
        int rc = ring_init(&eng->ready, eng->cfg.pool_slots);
        if (rc != 0) {
            error_fail(&eng->einf, ERR_NOMEM, "ring_init", strerror(rc));
        } else {
            if (flow_init(&eng->flows, eng->cfg.flow_slots,
                          (uint64_t)eng->cfg.flow_idle_s * 1000000000ull,
                          (uint64_t)eng->cfg.flow_active_s * 1000000000ull,
                          &eng->einf) == ERR_OK) {
                run_with_socket(eng);
                flow_destroy(&eng->flows);
            }
            ring_destroy(&eng->ready);
        }
        pool_destroy(&eng->pool);
    }

    cap_close(&eng->cap);
}

int main(int argc, char **argv) {
    engine_mt eng;
    cli_opts_mt opts;

    memset(&eng, 0, sizeof eng);

    if (parse_args(argc, argv, &opts, &eng.einf) != ERR_OK) {
        error_print(&eng.einf);
        return exit_code(&eng);
    }
    if (opts.help) {
        usage(stdout, argv[0]);
        return 0;
    }

    if (load_config(&eng, &opts) == ERR_OK)
        run_engine(&eng);

    if (eng.einf.code != ERR_OK)
        error_print(&eng.einf);
    return exit_code(&eng);
}
