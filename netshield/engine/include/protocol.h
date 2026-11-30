#ifndef NETSHIELD_PROTOCOL_H
#define NETSHIELD_PROTOCOL_H

#include <stdint.h>

#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP  0x0806
#define ETHERTYPE_IPV6 0x86DD

#define IPPROTO_ICMP 1
#define IPPROTO_TCP  6
#define IPPROTO_UDP  17

#define TCP_FLAG_FIN 0x01
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_RST 0x04
#define TCP_FLAG_PSH 0x08
#define TCP_FLAG_ACK 0x10
#define TCP_FLAG_URG 0x20
#define TCP_FLAG_ECE 0x40
#define TCP_FLAG_CWR 0x80

#define ANOMALY_NULL_SCAN    0x01
#define ANOMALY_XMAS_SCAN    0x02
#define ANOMALY_SYN_FIN      0x04
#define ANOMALY_SYN_RST      0x08
#define ANOMALY_FIN_ONLY     0x10
#define ANOMALY_BAD_CHECKSUM 0x20

#pragma pack(push, 1)

typedef struct {
    uint8_t  dest_mac[6];
    uint8_t  src_mac[6];
    uint16_t eth_type;
} EthHeader;

typedef struct {
    uint8_t  ver_ihl;       /* Bits 7-4: Version, Bits 3-0: IHL (in 32-bit words) */
    uint8_t  tos;
    uint16_t total_len;     /* Network byte order */
    uint16_t id;
    uint16_t flags_offset;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;      /* Network byte order */
    uint32_t src_ip;        /* Network byte order */
    uint32_t dst_ip;        /* Network byte order */
} Ipv4Header;

typedef struct {
    uint16_t src_port;      /* Network byte order */
    uint16_t dst_port;      /* Network byte order */
    uint32_t seq_num;       /* Network byte order */
    uint32_t ack_num;       /* Network byte order */
    uint8_t  data_offset;   /* High 4 bits: Data offset (in 32-bit words) */
    uint8_t  flags;         /* TCP flags */
    uint16_t window_size;
    uint16_t checksum;
    uint16_t urgent_ptr;
} TcpHeader;

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} UdpHeader;

typedef struct {
    uint16_t htype;
    uint16_t ptype;
    uint8_t  hlen;
    uint8_t  plen;
    uint16_t opcode;        /* 1 = Request, 2 = Reply */
    uint8_t  sender_mac[6];
    uint32_t sender_ip;
    uint8_t  target_mac[6];
    uint32_t target_ip;
} ArpHeader;

#pragma pack(pop)

#endif /* NETSHIELD_PROTOCOL_H */
