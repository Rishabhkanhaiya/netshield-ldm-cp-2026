#include "benchmark.h"
#include <string.h>

#if defined(__clang__)
#define NETSHIELD_OPTNONE __attribute__((optnone))
#elif defined(__GNUC__)
#define NETSHIELD_OPTNONE __attribute__((optimize("O0")))
#else
#define NETSHIELD_OPTNONE
#endif

/* =========================================================================
 * Pure C Reference Implementations (Unoptimized standard C baseline)
 * ========================================================================= */

NETSHIELD_OPTNONE int32_t c_parse_ipv4_tcp(const uint8_t *buf, uint32_t len, ParsedHeader *out) {
    if (len < 14) return -1;

    uint16_t eth_type = (uint16_t)((buf[12] << 8) | buf[13]);
    out->eth_type = eth_type;
    if (eth_type != 0x0800) return -2;

    if (len < 34) return -3;

    uint8_t ver_ihl = buf[14];
    uint8_t version = ver_ihl >> 4;
    uint8_t ihl = ver_ihl & 0x0F;
    out->ip_version = version;
    out->ip_ihl = ihl;

    if (version != 4 || ihl < 5) return -3;

    uint32_t ihl_bytes = ihl * 4;
    if (len < 14 + ihl_bytes) return -3;

    out->ip_total_len = (uint16_t)((buf[16] << 8) | buf[17]);
    out->ip_ttl = buf[22];
    out->ip_proto = buf[23];
    out->ip_checksum = (uint16_t)((buf[24] << 8) | buf[25]);

    /* Copy raw network IPs */
    memcpy(&out->src_ip, &buf[26], 4);
    memcpy(&out->dst_ip, &buf[30], 4);

    if (out->ip_proto != 6) return -4;

    uint32_t tcp_offset = 14 + ihl_bytes;
    if (len < tcp_offset + 20) return -5;

    out->src_port = (uint16_t)((buf[tcp_offset] << 8) | buf[tcp_offset + 1]);
    out->dst_port = (uint16_t)((buf[tcp_offset + 2] << 8) | buf[tcp_offset + 3]);

    out->tcp_seq = ((uint32_t)buf[tcp_offset + 4] << 24) |
                   ((uint32_t)buf[tcp_offset + 5] << 16) |
                   ((uint32_t)buf[tcp_offset + 6] << 8)  |
                   ((uint32_t)buf[tcp_offset + 7]);

    out->tcp_offset = buf[tcp_offset + 12] >> 4;
    out->tcp_flags = buf[tcp_offset + 13];

    uint32_t eff_ip_len = (uint32_t)out->ip_total_len;
    if (eff_ip_len == len) {
        eff_ip_len -= 14; /* Exclude 14-byte Ethernet header if total_len equals raw frame length */
    }
    int32_t calc_payload = (int32_t)eff_ip_len - (int32_t)ihl_bytes - ((int32_t)out->tcp_offset * 4);
    out->payload_len = (calc_payload > 0) ? (uint16_t)calc_payload : 0;

    return 0;
}

NETSHIELD_OPTNONE int32_t c_verify_ipv4_checksum(const uint8_t *ip_hdr, uint32_t ihl_bytes) {
    if (ihl_bytes < 20 || (ihl_bytes & 1)) return 0;

    uint32_t sum = 0;
    const uint16_t *ptr = (const uint16_t *)ip_hdr;
    uint32_t words = ihl_bytes / 2;

    for (uint32_t i = 0; i < words; ++i) {
        sum += ptr[i];
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    uint16_t final_sum = (uint16_t)(~sum);
    return (final_sum == 0) ? 1 : 0;
}

NETSHIELD_OPTNONE uint32_t c_check_tcp_anomalies(uint8_t tcp_flags) {
    uint32_t mask = 0;

    if (tcp_flags == 0x00) {
        mask |= 0x01; /* NULL Scan */
        return mask;
    }

    if ((tcp_flags & 0x29) == 0x29) mask |= 0x02; /* Xmas Scan */
    if ((tcp_flags & 0x03) == 0x03) mask |= 0x04; /* SYN+FIN */
    if ((tcp_flags & 0x06) == 0x06) mask |= 0x08; /* SYN+RST */
    if (tcp_flags == 0x01)         mask |= 0x10; /* FIN-only */

    return mask;
}

/* =========================================================================
 * Live Benchmark Profiler
 * ========================================================================= */

void benchmark_init(BenchmarkStats *stats) {
    if (!stats) return;
    stats->total_asm_cycles = 0;
    stats->total_c_cycles = 0;
    stats->sample_count = 0;
    stats->avg_asm_cycles = 0.0;
    stats->avg_c_cycles = 0.0;
    stats->speedup_ratio = 1.0;
}

void benchmark_run_packet(const uint8_t *buf, uint32_t len, BenchmarkStats *stats, ParsedHeader *out_asm, uint64_t *out_asm_cycles) {
    if (!buf || !stats) return;

    /* 1. Benchmark NASM Assembly Core */
    uint64_t t0 = asm_rdtsc_start();
    ParsedHeader asm_res;
    memset(&asm_res, 0, sizeof(asm_res));
    int32_t asm_status = asm_parse_ipv4_tcp(buf, len, &asm_res);

    if (asm_status == 0) {
        /* Verify checksum and check anomalies in NASM */
        asm_verify_ipv4_checksum(buf + 14, (uint32_t)asm_res.ip_ihl * 4);
        asm_check_tcp_anomalies(asm_res.tcp_flags);
    }
    uint64_t t1 = asm_rdtsc_end();
    uint64_t asm_cycles = (t1 > t0) ? (t1 - t0) : 1;
    asm_res.cycles_taken = asm_cycles;

    /* 2. Benchmark Pure C Reference */
    uint64_t c0 = asm_rdtsc_start();
    ParsedHeader c_res;
    memset(&c_res, 0, sizeof(c_res));
    int32_t c_status = c_parse_ipv4_tcp(buf, len, &c_res);

    if (c_status == 0) {
        c_verify_ipv4_checksum(buf + 14, (uint32_t)c_res.ip_ihl * 4);
        c_check_tcp_anomalies(c_res.tcp_flags);
    }
    uint64_t c1 = asm_rdtsc_end();
    uint64_t c_cycles = (c1 > c0) ? (c1 - c0) : 1;

    /* Update cumulative statistics */
    stats->total_asm_cycles += asm_cycles;
    stats->total_c_cycles += c_cycles;
    stats->sample_count++;
    stats->avg_asm_cycles = (double)stats->total_asm_cycles / (double)stats->sample_count;
    stats->avg_c_cycles = (double)stats->total_c_cycles / (double)stats->sample_count;

    if (stats->avg_asm_cycles > 0.0) {
        stats->speedup_ratio = stats->avg_c_cycles / stats->avg_asm_cycles;
    }

    if (out_asm) {
        *out_asm = asm_res;
    }
    if (out_asm_cycles) {
        *out_asm_cycles = asm_cycles;
    }
}
