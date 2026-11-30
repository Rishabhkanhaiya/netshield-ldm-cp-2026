#ifndef NETSHIELD_BENCHMARK_H
#define NETSHIELD_BENCHMARK_H

#include "asm_core.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t total_asm_cycles;
    uint64_t total_c_cycles;
    uint64_t sample_count;
    double   avg_asm_cycles;
    double   avg_c_cycles;
    double   speedup_ratio;
} BenchmarkStats;

/* Pure C Reference Implementations (for fair cycle comparison) */
int32_t c_parse_ipv4_tcp(const uint8_t *buf, uint32_t len, ParsedHeader *out);
int32_t c_verify_ipv4_checksum(const uint8_t *ip_hdr, uint32_t ihl_bytes);
uint32_t c_check_tcp_anomalies(uint8_t tcp_flags);

/* Benchmark manager */
void benchmark_init(BenchmarkStats *stats);
void benchmark_run_packet(const uint8_t *buf, uint32_t len, BenchmarkStats *stats, ParsedHeader *out_asm, uint64_t *out_asm_cycles);

#ifdef __cplusplus
}
#endif

#endif /* NETSHIELD_BENCHMARK_H */
