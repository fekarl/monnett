#ifndef CONFIG_H
#define CONFIG_H

#include <stdint.h>
#include "errors.h"

#ifndef DEFAULT_CONFIG
#define DEFAULT_CONFIG      "configs/default.toml"
#endif

#define CFG_SOURCE_MAX      256
#define CFG_FILTER_MAX      1024
#define CFG_SOCKET_MAX      108

#define DEF_SOURCE          "enp34s0"
#define DEF_FILTER          ""
#define DEF_PROMISC         1
#define DEF_TIMEOUT_MS      100
#define DEF_BUFFER_MB       64
#define DEF_POOL_SLOTS      8192

#define DEF_CAP_RUNTIME_US  200
#define DEF_CAP_DEADLINE_US 1000
#define DEF_CAP_PERIOD_US   1000

#define DEF_PRS_RUNTIME_US  300
#define DEF_PRS_BATCH       256

#define DEF_FLOW_SLOTS      65536
#define DEF_FLOW_IDLE_S     60
#define DEF_FLOW_ACTIVE_S   300

#define DEF_SOCKET          "/run/monnett.sock"
#define DEF_EXPORT_SLOTS    4096
#define DEF_EXP_BATCH       256

#define POOL_SLOTS_MIN      1024
#define POOL_SLOTS_MAX      65536
#define BUFFER_MB_MIN       1
#define BUFFER_MB_MAX       1024
#define TIMEOUT_MS_MIN      1
#define TIMEOUT_MS_MAX      1000
#define SCHED_US_MIN        10
#define SCHED_US_MAX        1000000
#define FLOW_SLOTS_MIN      1024
#define FLOW_SLOTS_MAX      1048576
#define FLOW_IDLE_S_MIN     1
#define FLOW_IDLE_S_MAX     3600
#define FLOW_ACTIVE_S_MAX   86400
#define EXPORT_SLOTS_MIN    256
#define EXPORT_SLOTS_MAX    65536

typedef struct cli_opts {
    const char *config;
    const char *source;
    const char *filter;
    int         dump;
    int         stats;
    int         wait;
    int         help;
} cli_opts_mt;

typedef struct engine_config {
    char     source[CFG_SOURCE_MAX];
    char     filter[CFG_FILTER_MAX];
    int      is_file;
    int      promisc;
    int      timeout_ms;
    int      buffer_mb;
    uint32_t pool_slots;
    uint64_t cap_runtime_us;
    uint64_t cap_deadline_us;
    uint64_t cap_period_us;
    uint64_t prs_runtime_us;
    uint32_t prs_batch;
    uint32_t flow_slots;
    uint32_t flow_idle_s;
    uint32_t flow_active_s;
    char     socket[CFG_SOCKET_MAX];
    uint32_t export_slots;
    uint32_t exp_batch;
    int      dump;
    int      stats;
    int      wait;
    int      file_loaded;
} engine_config_mt;

void config_defaults(engine_config_mt *cfg);

error_code_mt config_check_perms(const char *path, error_info_mt *einf);

error_code_mt config_load(engine_config_mt *cfg, const char *path,
                          int required, error_info_mt *einf);

error_code_mt config_apply_args(engine_config_mt *cfg,
                                const cli_opts_mt *opts,
                                error_info_mt *einf);

error_code_mt config_validate(engine_config_mt *cfg, error_info_mt *einf);

void config_print(const engine_config_mt *cfg, const char *path);

#endif
