#include "detector.h"
#include "protocol.h"
#include "pcap_writer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static PcapWriter g_pcap_writer;
static bool g_pcap_initialized = false;

/* Convert 32-bit IPv4 (in network byte order) to string */
static void ip_to_str(uint32_t ip, char *buf, size_t max_len) {
    const uint8_t *b = (const uint8_t *)&ip;
    snprintf(buf, max_len, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

/* Convert 6-byte MAC to string */
static void mac_to_str(const uint8_t *mac, char *buf, size_t max_len) {
    snprintf(buf, max_len, "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* Generate hex string dump of packet */
static void bytes_to_hex(const uint8_t *data, uint32_t len, char *out, size_t max_len) {
    size_t out_idx = 0;
    uint32_t dump_len = (len > 48) ? 48 : len; /* dump first up to 48 bytes */
    for (uint32_t i = 0; i < dump_len && out_idx + 3 < max_len; i++) {
        out_idx += snprintf(out + out_idx, max_len - out_idx, "%02X%s",
                            data[i], (i + 1 < dump_len) ? " " : "");
    }
}

/* Hash function for 5-tuple */
static uint32_t hash_flow_key(const FlowKey *k) {
    uint32_t h = k->src_ip ^ (k->dst_ip * 31);
    h ^= ((uint32_t)k->src_port << 16) | k->dst_port;
    h ^= (uint32_t)k->protocol * 17;
    return h % MAX_FLOWS;
}

void detector_init(DetectorState *state) {
    if (!state) return;
    memset(state, 0, sizeof(*state));

    state->stats.alpha = 0.20; /* EWMA smoothing */
    state->stats.ewma_pps = 10.0;
    state->stats.var_pps = 25.0;
    state->stats.ewma_bps = 8000.0;
    state->stats.var_bps = 1000000.0;

    benchmark_init(&state->benchmark);

    if (!g_pcap_initialized) {
        pcap_writer_open(&g_pcap_writer, "anomalies.pcap");
        g_pcap_initialized = true;
    }
}

static void sweep_stale_flows(DetectorState *state, uint64_t now_ms, uint64_t max_idle_ms) {
    uint32_t active = 0;
    for (uint32_t i = 0; i < MAX_FLOWS; i++) {
        if (state->flows[i].occupied) {
            if (now_ms - state->flows[i].last_seen_ms > max_idle_ms) {
                state->flows[i].occupied = false;
            } else {
                active++;
            }
        }
    }
    state->active_flow_count = active;
}

static FlowEntry* find_or_create_flow(DetectorState *state, const FlowKey *key, uint64_t now_ms) {
    uint32_t start_idx = hash_flow_key(key);
    uint32_t empty_idx = (uint32_t)-1;
    uint32_t stale_idx = (uint32_t)-1;
    uint32_t oldest_idx = start_idx;
    uint64_t oldest_time = (uint64_t)-1;

    for (uint32_t i = 0; i < MAX_FLOWS; i++) {
        uint32_t idx = (start_idx + i) % MAX_FLOWS;
        FlowEntry *e = &state->flows[idx];
        if (e->occupied) {
            if (e->key.src_ip == key->src_ip &&
                e->key.dst_ip == key->dst_ip &&
                e->key.src_port == key->src_port &&
                e->key.dst_port == key->dst_port &&
                e->key.protocol == key->protocol) {
                return e;
            }
            if (now_ms - e->last_seen_ms > FLOW_TIMEOUT_MS && stale_idx == (uint32_t)-1) {
                stale_idx = idx;
            }
            if (e->last_seen_ms < oldest_time) {
                oldest_time = e->last_seen_ms;
                oldest_idx = idx;
            }
        } else if (empty_idx == (uint32_t)-1) {
            empty_idx = idx;
        }
    }

    /* If table load factor > 75%, aggressively purge stale flows */
    if (state->active_flow_count >= (MAX_FLOWS * 3) / 4) {
        sweep_stale_flows(state, now_ms, 5000); /* 5s purge on high load */
        if (empty_idx == (uint32_t)-1) {
            for (uint32_t i = 0; i < MAX_FLOWS; i++) {
                uint32_t idx = (start_idx + i) % MAX_FLOWS;
                if (!state->flows[idx].occupied) {
                    empty_idx = idx;
                    break;
                }
            }
        }
    }

    /* Choose best target slot: empty > stale > oldest LRU */
    uint32_t target_idx = empty_idx;
    if (target_idx == (uint32_t)-1) {
        target_idx = (stale_idx != (uint32_t)-1) ? stale_idx : oldest_idx;
    }

    FlowEntry *e = &state->flows[target_idx];
    bool was_occupied = e->occupied;
    memset(e, 0, sizeof(*e));
    e->key = *key;
    e->occupied = true;
    e->first_seen_ms = now_ms;
    e->last_seen_ms = now_ms;
    if (!was_occupied) {
        state->active_flow_count++;
    }
    return e;
}

static void emit_alert(DetectorState *state, const char *severity, const char *attack,
                       const char *src_ip, const char *dst_ip, uint16_t src_port,
                       uint16_t dst_port, const char *desc, const uint8_t *packet,
                       uint32_t len, uint64_t now_ms) {
    state->total_threats++;

    /* Save to anomalies PCAP */
    if (g_pcap_initialized) {
        pcap_writer_write(&g_pcap_writer, packet, len, now_ms);
    }

    /* Print NDJSON event to stdout */
    printf("{\"type\":\"alert\",\"timestamp_ms\":%llu,\"severity\":\"%s\",\"attack\":\"%s\","
           "\"src_ip\":\"%s\",\"dst_ip\":\"%s\",\"src_port\":%u,\"dst_port\":%u,"
           "\"description\":\"%s\",\"total_threats\":%llu}\n",
           (unsigned long long)now_ms, severity, attack,
           src_ip ? src_ip : "0.0.0.0", dst_ip ? dst_ip : "0.0.0.0",
           src_port, dst_port, desc, (unsigned long long)state->total_threats);
    fflush(stdout);
}

void detector_process_packet(DetectorState *state, const uint8_t *packet_buf, uint32_t len, uint64_t now_ms) {
    if (!state || !packet_buf || len < 14) return;

    state->total_packets++;
    state->total_bytes += len;
    state->stats.window_packets++;
    state->stats.window_bytes += len;

    const EthHeader *eth = (const EthHeader *)packet_buf;
    uint16_t eth_type = ((uint16_t)packet_buf[12] << 8) | packet_buf[13];

    /* -------------------------------------------------------------------------
     * 1. ARP Inspection & Poisoning Detection
     * ------------------------------------------------------------------------- */
    if (eth_type == ETHERTYPE_ARP && len >= 14 + sizeof(ArpHeader)) {
        const ArpHeader *arp = (const ArpHeader *)(packet_buf + 14);
        uint16_t opcode = ((uint16_t)arp->opcode >> 8) | ((uint16_t)arp->opcode << 8);

        char sender_ip_str[32], sender_mac_str[32];
        ip_to_str(arp->sender_ip, sender_ip_str, sizeof(sender_ip_str));
        mac_to_str(arp->sender_mac, sender_mac_str, sizeof(sender_mac_str));

        bool found = false;
        for (uint32_t i = 0; i < state->arp_count; i++) {
            if (state->arp_cache[i].valid && state->arp_cache[i].ip == arp->sender_ip) {
                found = true;
                if (memcmp(state->arp_cache[i].mac, arp->sender_mac, 6) != 0) {
                    char old_mac_str[32];
                    mac_to_str(state->arp_cache[i].mac, old_mac_str, sizeof(old_mac_str));
                    char desc[128];
                    snprintf(desc, sizeof(desc), "MAC changed from %s to %s for IP %s",
                             old_mac_str, sender_mac_str, sender_ip_str);
                    emit_alert(state, "CRITICAL", "ARP_SPOOF", sender_ip_str, "BROADCAST",
                               0, 0, desc, packet_buf, len, now_ms);
                    memcpy(state->arp_cache[i].mac, arp->sender_mac, 6);
                }
                state->arp_cache[i].last_seen_ms = now_ms;
                break;
            }
        }

        if (!found && state->arp_count < MAX_ARP_ENTRIES) {
            ArpEntry *ae = &state->arp_cache[state->arp_count++];
            ae->ip = arp->sender_ip;
            memcpy(ae->mac, arp->sender_mac, 6);
            ae->last_seen_ms = now_ms;
            ae->valid = true;
        }
        (void)opcode;
        return;
    }

    /* -------------------------------------------------------------------------
     * 2. IPv4 & TCP Header Parsing via NASM Assembly Core
     * ------------------------------------------------------------------------- */
    ParsedHeader parsed;
    uint64_t asm_cycles = 0;
    benchmark_run_packet(packet_buf, len, &state->benchmark, &parsed, &asm_cycles);

    if (eth_type != ETHERTYPE_IPV4) {
        return;
    }

    if (len < 34) return;

    /* IPv4 Checksum Verification in NASM */
    uint32_t ihl_bytes = (uint32_t)(packet_buf[14] & 0x0F) * 4;
    int csum_valid = asm_verify_ipv4_checksum(packet_buf + 14, ihl_bytes);

    char src_ip_str[32], dst_ip_str[32];
    ip_to_str(parsed.src_ip, src_ip_str, sizeof(src_ip_str));
    ip_to_str(parsed.dst_ip, dst_ip_str, sizeof(dst_ip_str));

    if (!csum_valid) {
        char desc[96];
        snprintf(desc, sizeof(desc), "RFC 1071 1's complement checksum failure (Header: 0x%04X)", parsed.ip_checksum);
        emit_alert(state, "HIGH", "BAD_CHECKSUM", src_ip_str, dst_ip_str,
                   parsed.src_port, parsed.dst_port, desc, packet_buf, len, now_ms);
    }

    /* If TCP, verify signature anomalies and track flows */
    if (parsed.ip_proto == IPPROTO_TCP) {
        uint32_t anomaly_mask = asm_check_tcp_anomalies(parsed.tcp_flags);

        if (anomaly_mask & ANOMALY_NULL_SCAN) {
            emit_alert(state, "HIGH", "NULL_SCAN", src_ip_str, dst_ip_str,
                       parsed.src_port, parsed.dst_port,
                       "TCP packet with zero flags (RFC 793 violation)", packet_buf, len, now_ms);
        }
        if (anomaly_mask & ANOMALY_XMAS_SCAN) {
            emit_alert(state, "HIGH", "XMAS_SCAN", src_ip_str, dst_ip_str,
                       parsed.src_port, parsed.dst_port,
                       "Xmas tree scan detected (FIN+PSH+URG active simultaneously)", packet_buf, len, now_ms);
        }
        if (anomaly_mask & ANOMALY_SYN_FIN) {
            emit_alert(state, "CRITICAL", "SYN_FIN_SCAN", src_ip_str, dst_ip_str,
                       parsed.src_port, parsed.dst_port,
                       "Illegal SYN+FIN combination (Attempted firewall traversal)", packet_buf, len, now_ms);
        }
        if (anomaly_mask & ANOMALY_SYN_RST) {
            emit_alert(state, "HIGH", "SYN_RST_SCAN", src_ip_str, dst_ip_str,
                       parsed.src_port, parsed.dst_port,
                       "Illegal SYN+RST combination (Invalid TCP state)", packet_buf, len, now_ms);
        }
        if (anomaly_mask & ANOMALY_FIN_ONLY) {
            emit_alert(state, "MEDIUM", "FIN_ONLY_SCAN", src_ip_str, dst_ip_str,
                       parsed.src_port, parsed.dst_port,
                       "FIN-only stealth port scan probe", packet_buf, len, now_ms);
        }

        /* Update Flow Table */
        FlowKey key = {
            .src_ip = parsed.src_ip,
            .dst_ip = parsed.dst_ip,
            .src_port = parsed.src_port,
            .dst_port = parsed.dst_port,
            .protocol = parsed.ip_proto
        };
        FlowEntry *flow = find_or_create_flow(state, &key, now_ms);
        if (flow) {
            flow->packet_count++;
            flow->byte_count += len;
            flow->last_seen_ms = now_ms;
            if (parsed.tcp_flags & TCP_FLAG_SYN) flow->syn_count++;
            if (parsed.tcp_flags & TCP_FLAG_ACK) flow->ack_count++;

            /* Detect SYN Flood: high SYN-to-ACK ratio */
            if (flow->syn_count > 30 && flow->syn_count > (flow->ack_count * 4 + 10)) {
                char desc[128];
                snprintf(desc, sizeof(desc), "SYN Flood: %u SYNs vs %u ACKs from host",
                         flow->syn_count, flow->ack_count);
                emit_alert(state, "CRITICAL", "SYN_FLOOD", src_ip_str, dst_ip_str,
                           parsed.src_port, parsed.dst_port, desc, packet_buf, len, now_ms);
                flow->syn_count = 0; /* reset threshold to avoid alert storm */
            }
        }
    } else if (parsed.ip_proto == IPPROTO_UDP) {
        /* UDP flow tracking */
        uint16_t udp_src = ((uint16_t)packet_buf[14 + ihl_bytes] << 8) | packet_buf[14 + ihl_bytes + 1];
        uint16_t udp_dst = ((uint16_t)packet_buf[14 + ihl_bytes + 2] << 8) | packet_buf[14 + ihl_bytes + 3];
        FlowKey key = {
            .src_ip = parsed.src_ip,
            .dst_ip = parsed.dst_ip,
            .src_port = udp_src,
            .dst_port = udp_dst,
            .protocol = IPPROTO_UDP
        };
        FlowEntry *flow = find_or_create_flow(state, &key, now_ms);
        if (flow) {
            flow->packet_count++;
            flow->byte_count += len;
            flow->last_seen_ms = now_ms;
            if (flow->packet_count > 100 && (now_ms - flow->first_seen_ms) < 2000) {
                emit_alert(state, "HIGH", "UDP_FLOOD", src_ip_str, dst_ip_str,
                           udp_src, udp_dst, "High-rate UDP datagram flood detected", packet_buf, len, now_ms);
                flow->first_seen_ms = now_ms; /* reset window */
                flow->packet_count = 0;
            }
        }
    }

    /* -------------------------------------------------------------------------
     * 3. Packet Inspector Sample Stream (Sampled or high interest)
     * ------------------------------------------------------------------------- */
    /* Emit full bitwise inspection sample for live UI showcase */
    if ((state->total_packets % 3 == 0) || !csum_valid) {
        char hex_dump[160];
        bytes_to_hex(packet_buf, len, hex_dump, sizeof(hex_dump));

        uint8_t f = parsed.tcp_flags;
        printf("{\"type\":\"packet_sample\",\"timestamp_ms\":%llu,\"len\":%u,"
               "\"eth_type\":\"0x%04X\",\"version\":%u,\"ihl\":%u,\"ttl\":%u,"
               "\"proto\":\"%s\",\"src_ip\":\"%s\",\"dst_ip\":\"%s\","
               "\"src_port\":%u,\"dst_port\":%u,\"seq\":%u,\"payload_len\":%u,"
               "\"flags\":%u,\"flags_str\":\"%s%s%s%s%s%s\","
               "\"flags_breakdown\":{\"U\":%d,\"A\":%d,\"P\":%d,\"R\":%d,\"S\":%d,\"F\":%d},"
               "\"checksum\":%u,\"checksum_valid\":%s,\"cycles_asm\":%llu,\"hex_dump\":\"%s\"}\n",
               (unsigned long long)now_ms, len, parsed.eth_type,
               parsed.ip_version, parsed.ip_ihl, parsed.ip_ttl,
               (parsed.ip_proto == 6) ? "TCP" : (parsed.ip_proto == 17 ? "UDP" : "ICMP"),
               src_ip_str, dst_ip_str, parsed.src_port, parsed.dst_port,
               parsed.tcp_seq, parsed.payload_len, f,
               (f & TCP_FLAG_URG) ? "URG " : "",
               (f & TCP_FLAG_ACK) ? "ACK " : "",
               (f & TCP_FLAG_PSH) ? "PSH " : "",
               (f & TCP_FLAG_RST) ? "RST " : "",
               (f & TCP_FLAG_SYN) ? "SYN " : "",
               (f & TCP_FLAG_FIN) ? "FIN" : "",
               (f & TCP_FLAG_URG) ? 1 : 0,
               (f & TCP_FLAG_ACK) ? 1 : 0,
               (f & TCP_FLAG_PSH) ? 1 : 0,
               (f & TCP_FLAG_RST) ? 1 : 0,
               (f & TCP_FLAG_SYN) ? 1 : 0,
               (f & TCP_FLAG_FIN) ? 1 : 0,
               parsed.ip_checksum,
               csum_valid ? "true" : "false",
               (unsigned long long)asm_cycles,
               hex_dump);
        fflush(stdout);
    }
    (void)eth;
}

void detector_tick_250ms(DetectorState *state, uint64_t now_ms) {
    if (!state) return;

    /* 1. Calculate rate in this 250ms tick */
    double interval_sec = 0.25;
    double current_pps = (double)state->stats.window_packets / interval_sec;
    double current_bps = ((double)state->stats.window_bytes * 8.0) / interval_sec;

    state->stats.current_pps = current_pps;
    state->stats.current_bps = current_bps;
    state->stats.window_packets = 0;
    state->stats.window_bytes = 0;

    /* 2. Statistical EWMA & Z-Score update */
    double delta_pps = current_pps - state->stats.ewma_pps;
    state->stats.ewma_pps += state->stats.alpha * delta_pps;
    state->stats.var_pps = (1.0 - state->stats.alpha) * (state->stats.var_pps + state->stats.alpha * delta_pps * delta_pps);

    double std_dev_pps = sqrt(state->stats.var_pps);
    if (std_dev_pps > 1.0) {
        state->stats.z_score_pps = delta_pps / std_dev_pps;
    } else {
        state->stats.z_score_pps = 0.0;
    }

    /* Volumetric Anomaly Alert: Z-Score > 3.0 */
    if (state->stats.z_score_pps > 3.0 && current_pps > 150.0) {
        char desc[128];
        snprintf(desc, sizeof(desc), "Statistical traffic surge: Z-score = +%.2f (%.1f PPS vs baseline %.1f PPS)",
                 state->stats.z_score_pps, current_pps, state->stats.ewma_pps);
        printf("{\"type\":\"alert\",\"timestamp_ms\":%llu,\"severity\":\"HIGH\",\"attack\":\"VOLUMETRIC_FLOOD\","
               "\"src_ip\":\"0.0.0.0\",\"dst_ip\":\"BROADCAST\",\"src_port\":0,\"dst_port\":0,"
               "\"description\":\"%s\",\"total_threats\":%llu}\n",
               (unsigned long long)now_ms, desc, (unsigned long long)(state->total_threats + 1));
        state->total_threats++;
        fflush(stdout);
    }

    /* 3. Flow Aging / Eviction (10s idle threshold, 5s under load) */
    uint64_t max_idle = (state->active_flow_count >= (MAX_FLOWS * 3) / 4) ? 5000 : FLOW_TIMEOUT_MS;
    sweep_stale_flows(state, now_ms, max_idle);

    /* 4. Emit periodic metrics NDJSON */
    double mbps = (current_bps / 1000000.0);
    printf("{\"type\":\"metrics\",\"timestamp_ms\":%llu,\"pps\":%.2f,\"bps\":%.2f,\"mbps\":%.3f,"
           "\"ewma_pps\":%.2f,\"z_score_pps\":%.2f,\"active_flows\":%u,\"total_packets\":%llu,"
           "\"total_threats\":%llu,\"asm_avg_cycles\":%.2f,\"c_avg_cycles\":%.2f,\"speedup_ratio\":%.2f}\n",
           (unsigned long long)now_ms,
           current_pps,
           current_bps,
           mbps,
           state->stats.ewma_pps,
           state->stats.z_score_pps,
           state->active_flow_count,
           (unsigned long long)state->total_packets,
           (unsigned long long)state->total_threats,
           state->benchmark.avg_asm_cycles,
           state->benchmark.avg_c_cycles,
           state->benchmark.speedup_ratio);
    fflush(stdout);
}
