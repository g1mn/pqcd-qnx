#ifndef PQC_STATS_H
#define PQC_STATS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define PQC_MAX_PRIO            256
#define PQC_MAX_STORED_SAMPLES  131072U

void pqc_stats_init(void);
void pqc_stats_set_p2_budget(uint32_t budget_ms);
uint32_t pqc_stats_get_p2_budget(void);
void pqc_stats_record(uint8_t prio, uint32_t tot_lat_us, uint32_t svc_lat_us, bool is_error);
void pqc_stats_reset(void);
int pqc_stats_format(char *buf, size_t buf_len, const char *backend, int threads, const char *prio_mode);

/* Helper for testing percentile calculation */
uint32_t pqc_calc_nearest_rank_percentile(const uint32_t *sorted_samples, size_t n, double pct);

#endif /* PQC_STATS_H */
