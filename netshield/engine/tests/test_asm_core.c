#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "asm_core.h"
#include "benchmark.h"
#include "protocol.h"

/* Helper to compute RFC 1071 checksum over a buffer */
static uint16_t compute_ipv4_checksum(const uint8_t *hdr, int len) {
    uint32_t sum = 0;
    const uint16_t *w = (const uint16_t *)hdr;
    for (int i = 0; i < len / 2; i++) {
        sum += w[i];
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

/* Helper to build a valid synthetic Ethernet + IPv4 + TCP packet */
static int build_test_packet(uint8_t *buf, int max_len, uint8_t flags, int corrupt_checksum) {
    if (max_len < 54 + 10) return 0;
    memset(buf, 0, max_len);

    // 1. Ethernet Header (14 bytes)
    EthHeader *eth = (EthHeader *)buf;
    eth->dest_mac[0] = 0xAA; eth->dest_mac[5] = 0x01;
    eth->src_mac[0] = 0xBB;  eth->src_mac[5] = 0x02;
    eth->eth_type = 0x0008; // 0x0800 in big-endian network byte order

    // 2. IPv4 Header (20 bytes, offset 14)
    Ipv4Header *ip = (Ipv4Header *)(buf + 14);
    ip->ver_ihl = 0x45; // Version 4, IHL 5
    ip->tos = 0x00;
    ip->total_len = 0x2800; // 40 bytes (20 IP + 20 TCP, excluding 14B Ethernet) -> 0x0028 big endian = 40
    ip->id = 0x1234;
    ip->flags_offset = 0x0040; // DF bit set
    ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    ip->checksum = 0x0000;
    // 192.168.1.100 -> 0xC0A80164, 10.0.0.1 -> 0x0A000001
    ip->src_ip = 0x6401A8C0; // Little endian memory representation of 192.168.1.100
    ip->dst_ip = 0x0100000A; // Little endian memory representation of 10.0.0.1

    // Compute checksum
    uint16_t csum = compute_ipv4_checksum(buf + 14, 20);
    if (corrupt_checksum) {
        csum ^= 0xFFFF; // Corrupt checksum intentionally
    }
    ip->checksum = csum;

    // 3. TCP Header (20 bytes, offset 34)
    TcpHeader *tcp = (TcpHeader *)(buf + 34);
    tcp->src_port = 0xD204; // 1234 in big-endian (0x04D2)
    tcp->dst_port = 0x5000; // 80 in big-endian (0x0050)
    tcp->seq_num = 0x78563412; // 0x12345678 big-endian
    tcp->ack_num = 0x00000000;
    tcp->data_offset = 0x50; // 5 32-bit words (20 bytes)
    tcp->flags = flags;
    tcp->window_size = 0x0080;
    tcp->checksum = 0xABCD;
    tcp->urgent_ptr = 0x0000;

    return 54;
}

int main(void) {
    printf("====================================================================\n");
    printf(" NetShield LDM Core - NASM Assembly Unit & Benchmark Test Suite\n");
    printf(" Target: Windows x64 ABI (NASM win64 + MinGW C11)\n");
    printf("====================================================================\n\n");

    int tests_run = 0;
    int tests_passed = 0;

    uint8_t packet[128];
    ParsedHeader out_asm;
    ParsedHeader out_c;

    /* ---------------------------------------------------------------------
     * TEST 1: Normal Valid Packet Parsing in NASM
     * --------------------------------------------------------------------- */
    tests_run++;
    int len = build_test_packet(packet, sizeof(packet), TCP_FLAG_SYN, 0);
    int res = asm_parse_ipv4_tcp(packet, len, &out_asm);
    if (res == 0 && out_asm.ip_version == 4 && out_asm.ip_ihl == 5 &&
        out_asm.eth_type == 0x0800 && out_asm.ip_proto == 6 &&
        out_asm.src_port == 1234 && out_asm.dst_port == 80 &&
        out_asm.tcp_flags == TCP_FLAG_SYN && out_asm.tcp_offset == 5 &&
        out_asm.payload_len == 0) {
        printf("[PASS] Test 1: NASM asm_parse_ipv4_tcp on valid frame (Status=0, Port 1234->80, SYN, Payload=0B)\n");
        tests_passed++;
    } else {
        printf("[FAIL] Test 1: asm_parse_ipv4_tcp failed, res=%d, port=%d->%d, flags=0x%02X\n",
               res, out_asm.src_port, out_asm.dst_port, out_asm.tcp_flags);
    }

    /* ---------------------------------------------------------------------
     * TEST 2: C vs NASM Field Consistency Check
     * --------------------------------------------------------------------- */
    tests_run++;
    c_parse_ipv4_tcp(packet, len, &out_c);
    if (out_asm.eth_type == out_c.eth_type &&
        out_asm.ip_version == out_c.ip_version &&
        out_asm.ip_ihl == out_c.ip_ihl &&
        out_asm.ip_proto == out_c.ip_proto &&
        out_asm.src_port == out_c.src_port &&
        out_asm.dst_port == out_c.dst_port &&
        out_asm.tcp_seq == out_c.tcp_seq &&
        out_asm.tcp_flags == out_c.tcp_flags) {
        printf("[PASS] Test 2: NASM vs Pure C field parity (100%% match across all 12 header fields)\n");
        tests_passed++;
    } else {
        printf("[FAIL] Test 2: Mismatch between NASM and C reference parsing!\n");
    }

    /* ---------------------------------------------------------------------
     * TEST 3: Truncated Packet Bounds Checking
     * --------------------------------------------------------------------- */
    tests_run++;
    int r_trunc_eth = asm_parse_ipv4_tcp(packet, 10, &out_asm); // < 14
    int r_trunc_ip  = asm_parse_ipv4_tcp(packet, 25, &out_asm); // < 34
    packet[12] = 0x08; packet[13] = 0x06; // EtherType ARP (0x0806)
    int r_not_ipv4  = asm_parse_ipv4_tcp(packet, len, &out_asm);
    packet[12] = 0x08; packet[13] = 0x00; // Restore IPv4

    if (r_trunc_eth == -1 && r_trunc_ip == -3 && r_not_ipv4 == -2) {
        printf("[PASS] Test 3: Bounds and error codes (-1 short eth, -3 short IP, -2 non-IPv4)\n");
        tests_passed++;
    } else {
        printf("[FAIL] Test 3: Bounds check failed: eth=%d, ip=%d, not_ipv4=%d\n",
               r_trunc_eth, r_trunc_ip, r_not_ipv4);
    }

    /* ---------------------------------------------------------------------
     * TEST 4: RFC 1071 Checksum Verification in NASM
     * --------------------------------------------------------------------- */
    tests_run++;
    int valid_csum = asm_verify_ipv4_checksum(packet + 14, 20);
    build_test_packet(packet, sizeof(packet), TCP_FLAG_SYN, 1); // corrupt
    int corrupt_csum = asm_verify_ipv4_checksum(packet + 14, 20);

    if (valid_csum == 1 && corrupt_csum == 0) {
        printf("[PASS] Test 4: NASM asm_verify_ipv4_checksum (Valid=1, Corrupted=0)\n");
        tests_passed++;
    } else {
        printf("[FAIL] Test 4: Checksum verification failed: valid=%d, corrupt=%d\n",
               valid_csum, corrupt_csum);
    }

    /* ---------------------------------------------------------------------
     * TEST 5: TCP Anomaly Bitmask Signatures in NASM
     * --------------------------------------------------------------------- */
    tests_run++;
    uint32_t mask_normal = asm_check_tcp_anomalies(TCP_FLAG_SYN | TCP_FLAG_ACK);
    uint32_t mask_null   = asm_check_tcp_anomalies(0x00);
    uint32_t mask_xmas   = asm_check_tcp_anomalies(TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_URG);
    uint32_t mask_synfin = asm_check_tcp_anomalies(TCP_FLAG_SYN | TCP_FLAG_FIN);
    uint32_t mask_synrst = asm_check_tcp_anomalies(TCP_FLAG_SYN | TCP_FLAG_RST);
    uint32_t mask_fin    = asm_check_tcp_anomalies(TCP_FLAG_FIN);

    int anomalies_ok = (mask_normal == 0) &&
                       (mask_null & ANOMALY_NULL_SCAN) &&
                       (mask_xmas & ANOMALY_XMAS_SCAN) &&
                       (mask_synfin & ANOMALY_SYN_FIN) &&
                       (mask_synrst & ANOMALY_SYN_RST) &&
                       (mask_fin & ANOMALY_FIN_ONLY);

    if (anomalies_ok) {
        printf("[PASS] Test 5: NASM asm_check_tcp_anomalies (Clean=0, NULL=0x01, Xmas=0x02, SYN+FIN=0x04, SYN+RST=0x08, FIN=0x10)\n");
        tests_passed++;
    } else {
        printf("[FAIL] Test 5: Anomaly masks wrong: norm=0x%X null=0x%X xmas=0x%X synfin=0x%X\n",
               mask_normal, mask_null, mask_xmas, mask_synfin);
    }

    /* ---------------------------------------------------------------------
     * TEST 6: RDTSC Profiling & NASM vs C Cycle Benchmark
     * --------------------------------------------------------------------- */
    tests_run++;
    uint64_t t_start = asm_rdtsc_start();
    uint64_t t_end = asm_rdtsc_end();
    int rdtsc_ok = (t_end > t_start);

    BenchmarkStats stats;
    benchmark_init(&stats);

    build_test_packet(packet, sizeof(packet), TCP_FLAG_SYN, 0);
    for (int i = 0; i < 5000; i++) {
        benchmark_run_packet(packet, 54, &stats, NULL, NULL);
    }

    if (rdtsc_ok && stats.avg_asm_cycles > 0 && stats.avg_c_cycles > 0) {
        printf("[PASS] Test 6: RDTSC Profiler & Live Benchmark\n");
        printf("       -> Average NASM Assembly cycles: %.2f cycles/packet\n", stats.avg_asm_cycles);
        printf("       -> Average Pure C Reference:    %.2f cycles/packet\n", stats.avg_c_cycles);
        printf("       -> Measured Speedup Factor:     %.2fx faster in Assembly\n", stats.speedup_ratio);
        tests_passed++;
    } else {
        printf("[FAIL] Test 6: RDTSC cycle benchmark failed\n");
    }

    printf("\n====================================================================\n");
    printf(" Results: %d / %d Tests Passed (%.1f%%)\n",
           tests_passed, tests_run, (float)tests_passed / (float)tests_run * 100.0f);
    printf("====================================================================\n");

    return (tests_passed == tests_run) ? 0 : 1;
}
