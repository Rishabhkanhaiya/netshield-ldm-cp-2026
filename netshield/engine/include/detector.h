#ifndef NETSHIELD_DETECTOR_H
#define NETSHIELD_DETECTOR_H

#include <stdint.h>
#include <stdbool.h>
#include "asm_core.h"
#include "benchmark.h"

#define MAX_FLOWS 1024
#define MAX_ARP_ENTRIES 256
#define FLOW_TIMEOUT_MS 10000

/* Flow 5-Tuple */
typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;
} FlowKey;

typedef struct {
    FlowKey  key;
    uint64_t packet_count;
    uint64_t byte_count;
    uint32_t syn_count;
    uint32_t ack_count;
    uint64_t first_seen_ms;
    uint64_t last_seen_ms;
    bool     occupied;
} FlowEntry;

/* ARP Cache Entry */
typedef struct {
    uint32_t ip;
    uint8_t  mac[6];
    uint64_t last_seen_ms;
    bool     valid;
} ArpEntry;

/* Statistical EWMA & Z-Score Tracker */
typedef struct {
    double   alpha;              /* Smoothing factor (e.g. 0.15) */
    double   ewma_pps;
    double   var_pps;
    double   current_pps;
    double   z_score_pps;

    double   ewma_bps;
    double   var_bps;
    double   current_bps;
    double   z_score_bps;

    uint64_t window_packets;
    uint64_t window_bytes;
    uint64_t last_window_tick_ms;
} StatisticalTracker;

/* Overall Engine State */
typedef struct {
    FlowEntry          flows[MAX_FLOWS];
    uint32_t           active_flow_count;

    ArpEntry           arp_cache[MAX_ARP_ENTRIES];
    uint32_t           arp_count;

    StatisticalTracker stats;
    BenchmarkStats     benchmark;

    uint64_t           total_packets;
    uint64_t           total_bytes;
    uint64_t           total_threats;
    uint64_t           start_time_ms;
} DetectorState;

/* Function prototypes */
void detector_init(DetectorState *state);
void detector_process_packet(DetectorState *state, const uint8_t *packet_buf, uint32_t len, uint64_t now_ms);
void detector_tick_250ms(DetectorState *state, uint64_t now_ms);

#endif /* NETSHIELD_DETECTOR_H */
