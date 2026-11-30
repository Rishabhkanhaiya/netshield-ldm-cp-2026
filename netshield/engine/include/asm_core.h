#ifndef NETSHIELD_ASM_CORE_H
#define NETSHIELD_ASM_CORE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Structure populated by asm_parse_ipv4_tcp
 * Binary layout matches NASM struct offsets:
 *   +0:  eth_type      (uint16_t)
 *   +2:  ip_version    (uint8_t)
 *   +3:  ip_ihl        (uint8_t)
 *   +4:  ip_total_len  (uint16_t)
 *   +6:  ip_ttl        (uint8_t)
 *   +7:  ip_proto      (uint8_t)
 *   +8:  src_ip        (uint32_t)  [Network byte order]
 *   +12: dst_ip        (uint32_t)  [Network byte order]
 *   +16: src_port      (uint16_t)  [Host byte order]
 *   +18: dst_port      (uint16_t)  [Host byte order]
 *   +20: tcp_seq       (uint32_t)  [Host byte order]
 *   +24: tcp_flags     (uint8_t)   [Raw flags byte: UAPRSF]
 *   +25: tcp_offset    (uint8_t)   [Data offset in 32-bit words]
 *   +26: ip_checksum   (uint16_t)  [Host byte order]
 *   +28: payload_len   (uint16_t)  [Host byte order]
 *   +30: padding       (uint16_t)  [Alignment padding]
 *   +32: cycles_taken  (uint64_t)  [RDTSC delta]
 */
typedef struct {
    uint16_t eth_type;
    uint8_t  ip_version;
    uint8_t  ip_ihl;
    uint16_t ip_total_len;
    uint8_t  ip_ttl;
    uint8_t  ip_proto;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t tcp_seq;
    uint8_t  tcp_flags;
    uint8_t  tcp_offset;
    uint16_t ip_checksum;
    uint16_t payload_len;
    uint16_t padding;
    uint64_t cycles_taken;
} ParsedHeader;

/*
 * asm_parse_ipv4_tcp:
 *   Extracts L2/L3/L4 fields using bitwise shifts, masks, and byte order swaps in x86-64 registers.
 *   Returns:
 *      0  = Success (IPv4 + TCP packet successfully parsed)
 *     -1  = Buffer length too short for Ethernet header (< 14 bytes)
 *     -2  = EtherType is not IPv4 (0x0800)
 *     -3  = Buffer length too short for IPv4 header / invalid IHL (< 20 bytes)
 *     -4  = Not TCP protocol (e.g., UDP or ICMP; partial L3 info still parsed)
 *     -5  = Buffer length too short for TCP header
 */
int32_t asm_parse_ipv4_tcp(const uint8_t *buf, uint32_t len, ParsedHeader *out);

/*
 * asm_verify_ipv4_checksum:
 *   Validates RFC 1071 16-bit 1's complement IP checksum in registers.
 *   Returns:
 *      1  = Valid checksum
 *      0  = Corrupted or spoofed checksum
 */
int32_t asm_verify_ipv4_checksum(const uint8_t *ip_hdr, uint32_t ihl_bytes);

/*
 * asm_check_tcp_anomalies:
 *   Fast bitmask testing on TCP flags byte (TEST/AND/CMP).
 *   Returns bitmask:
 *     BIT 0 (0x01): NULL Scan (flags == 0)
 *     BIT 1 (0x02): Xmas Scan ((flags & 0x29) == 0x29 -> FIN+PSH+URG)
 *     BIT 2 (0x04): SYN+FIN ((flags & 0x03) == 0x03)
 *     BIT 3 (0x08): SYN+RST ((flags & 0x06) == 0x06)
 *     BIT 4 (0x10): FIN-only stealth scan (flags == 0x01)
 */
uint32_t asm_check_tcp_anomalies(uint8_t tcp_flags);

/*
 * Cycle-level benchmarking primitives via CPUID + RDTSC / RDTSCP.
 */
uint64_t asm_rdtsc_start(void);
uint64_t asm_rdtsc_end(void);

#ifdef __cplusplus
}
#endif

#endif /* NETSHIELD_ASM_CORE_H */
