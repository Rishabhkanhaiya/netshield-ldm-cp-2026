#include "simulator.h"
#include "protocol.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static uint16_t calc_checksum(const uint8_t *hdr, int len) {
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

void simulator_init(SimulatorState *sim) {
    if (!sim) return;
    sim->pending_attack = ATTACK_NONE;
    sim->attack_burst_remaining = 0;
    sim->last_periodic_attack_ms = 0;
    sim->auto_attack_enabled = false;
    srand(1337);
}

void simulator_trigger_attack(SimulatorState *sim, const char *attack_name) {
    if (!sim || !attack_name) return;

    if (strcmp(attack_name, "syn_flood") == 0) {
        sim->pending_attack = ATTACK_SYN_FLOOD;
        sim->attack_burst_remaining = 45;
    } else if (strcmp(attack_name, "xmas_scan") == 0) {
        sim->pending_attack = ATTACK_XMAS_SCAN;
        sim->attack_burst_remaining = 8;
    } else if (strcmp(attack_name, "null_scan") == 0) {
        sim->pending_attack = ATTACK_NULL_SCAN;
        sim->attack_burst_remaining = 8;
    } else if (strcmp(attack_name, "arp_spoof") == 0) {
        sim->pending_attack = ATTACK_ARP_SPOOF;
        sim->attack_burst_remaining = 6;
    } else if (strcmp(attack_name, "bad_checksum") == 0) {
        sim->pending_attack = ATTACK_BAD_CHECKSUM;
        sim->attack_burst_remaining = 5;
    } else if (strcmp(attack_name, "udp_flood") == 0) {
        sim->pending_attack = ATTACK_UDP_FLOOD;
        sim->attack_burst_remaining = 110;
    }
}

int simulator_generate_packet(SimulatorState *sim, uint8_t *buffer, uint32_t max_len, uint64_t now_ms) {
    if (!buffer || max_len < 100) return 0;
    memset(buffer, 0, max_len);

    /* -------------------------------------------------------------------------
     * Handle Attack Injections
     * ------------------------------------------------------------------------- */
    if (sim->attack_burst_remaining > 0) {
        sim->attack_burst_remaining--;
        AttackType current = sim->pending_attack;
        if (sim->attack_burst_remaining == 0) {
            sim->pending_attack = ATTACK_NONE;
        }

        if (current == ATTACK_ARP_SPOOF) {
            EthHeader *eth = (EthHeader *)buffer;
            memset(eth->dest_mac, 0xFF, 6); /* Broadcast */
            eth->src_mac[0] = 0xDE; eth->src_mac[1] = 0xAD;
            eth->src_mac[2] = 0xBE; eth->src_mac[3] = 0xEF;
            eth->src_mac[4] = 0x00; eth->src_mac[5] = 0x01;
            eth->eth_type = 0x0608; /* 0x0806 big endian */

            ArpHeader *arp = (ArpHeader *)(buffer + 14);
            arp->htype = 0x0100; /* Ethernet (0x0001 big endian) */
            arp->ptype = 0x0008; /* IPv4 (0x0800 big endian) */
            arp->hlen = 6;
            arp->plen = 4;
            arp->opcode = 0x0200; /* ARP Reply (0x0002 big endian) */
            memcpy(arp->sender_mac, eth->src_mac, 6);
            arp->sender_ip = 0x0101A8C0; /* 192.168.1.1 (Gateway IP being spoofed) */
            memset(arp->target_mac, 0xFF, 6);
            arp->target_ip = 0x6401A8C0; /* 192.168.1.100 */
            return 14 + sizeof(ArpHeader);
        }

        /* Build IPv4 base */
        EthHeader *eth = (EthHeader *)buffer;
        eth->dest_mac[0] = 0x00; eth->dest_mac[1] = 0x1A; eth->dest_mac[2] = 0x2B;
        eth->dest_mac[3] = 0x3C; eth->dest_mac[4] = 0x4D; eth->dest_mac[5] = 0x5E;
        eth->src_mac[0] = 0xFE; eth->src_mac[1] = 0xED; eth->src_mac[2] = 0xFA;
        eth->src_mac[3] = 0xCE; eth->src_mac[4] = 0x00; eth->src_mac[5] = (uint8_t)(rand() % 255);
        eth->eth_type = 0x0008; /* 0x0800 big endian */

        Ipv4Header *ip = (Ipv4Header *)(buffer + 14);
        ip->ver_ihl = 0x45;
        ip->tos = 0x00;
        ip->id = (uint16_t)rand();
        ip->ttl = 64;

        if (current == ATTACK_UDP_FLOOD) {
            ip->total_len = 0x2A00; /* 42 bytes (20 IP + 8 UDP + 14 payload) -> 0x002A */
            ip->protocol = IPPROTO_UDP;
            ip->src_ip = 0x0000000A | ((uint32_t)(rand() % 255) << 24); /* 10.0.0.X */
            ip->dst_ip = 0x0100000A; /* 10.0.0.1 Target */
            ip->checksum = calc_checksum(buffer + 14, 20);

            UdpHeader *udp = (UdpHeader *)(buffer + 34);
            udp->src_port = (uint16_t)rand();
            udp->dst_port = 0x3500; /* Port 53 DNS */
            udp->length = 0x1600; /* 22 bytes */
            udp->checksum = 0;
            return 14 + 20 + 8 + 14;
        }

        /* TCP Attacks */
        ip->total_len = 0x2800; /* 40 bytes (20 IP + 20 TCP, excluding 14B Ethernet) -> 0x0028 */
        ip->protocol = IPPROTO_TCP;
        ip->dst_ip = 0x0100000A; /* 10.0.0.1 */

        uint8_t flags = TCP_FLAG_SYN;
        bool corrupt_checksum = false;

        if (current == ATTACK_SYN_FLOOD) {
            flags = TCP_FLAG_SYN;
            ip->src_ip = 0x0000A8C0 | ((uint32_t)(rand() % 250 + 1) << 24); /* Random 192.168.0.X */
        } else if (current == ATTACK_XMAS_SCAN) {
            flags = TCP_FLAG_FIN | TCP_FLAG_PSH | TCP_FLAG_URG; /* 0x29 Xmas */
            ip->src_ip = 0x6301A8C0; /* 192.168.1.99 Attacker */
        } else if (current == ATTACK_NULL_SCAN) {
            flags = 0x00; /* 0x00 NULL Scan */
            ip->src_ip = 0x6301A8C0;
        } else if (current == ATTACK_BAD_CHECKSUM) {
            flags = TCP_FLAG_ACK;
            ip->src_ip = 0x6301A8C0;
            corrupt_checksum = true;
        }

        uint16_t csum = calc_checksum(buffer + 14, 20);
        if (corrupt_checksum) {
            csum ^= 0xBEEF; /* Corrupt checksum */
        }
        ip->checksum = csum;

        TcpHeader *tcp = (TcpHeader *)(buffer + 34);
        tcp->src_port = (uint16_t)rand();
        tcp->dst_port = 0x5000; /* Port 80 (0x0050 big endian) */
        tcp->seq_num = (uint32_t)rand();
        tcp->ack_num = 0;
        tcp->data_offset = 0x50; /* 5 32-bit words */
        tcp->flags = flags;
        tcp->window_size = 0x0080;
        tcp->checksum = 0x1234;

        return 54;
    }

    /* -------------------------------------------------------------------------
     * Normal Background Traffic Generator
     * ------------------------------------------------------------------------- */
    int r = rand() % 100;

    EthHeader *eth = (EthHeader *)buffer;
    eth->dest_mac[0] = 0x00; eth->dest_mac[1] = 0x50; eth->dest_mac[2] = 0x56;
    eth->dest_mac[3] = 0xC0; eth->dest_mac[4] = 0x00; eth->dest_mac[5] = 0x08;
    eth->src_mac[0] = 0x3C;  eth->src_mac[1] = 0xD9;  eth->src_mac[2] = 0x2B;
    eth->src_mac[3] = 0x44;  eth->src_mac[4] = 0x55;  eth->src_mac[5] = 0x66;

    if (r < 5) {
        /* Occasional clean ARP request/reply */
        eth->eth_type = 0x0608; /* 0x0806 ARP */
        ArpHeader *arp = (ArpHeader *)(buffer + 14);
        arp->htype = 0x0100;
        arp->ptype = 0x0008;
        arp->hlen = 6;
        arp->plen = 4;
        arp->opcode = 0x0100; /* Request */
        memcpy(arp->sender_mac, eth->src_mac, 6);
        arp->sender_ip = 0x6401A8C0; /* 192.168.1.100 */
        memset(arp->target_mac, 0, 6);
        arp->target_ip = 0x0101A8C0; /* 192.168.1.1 */
        return 14 + sizeof(ArpHeader);
    }

    /* Standard IPv4 frame */
    eth->eth_type = 0x0008; /* 0x0800 */
    Ipv4Header *ip = (Ipv4Header *)(buffer + 14);
    ip->ver_ihl = 0x45;
    ip->tos = 0x00;
    ip->id = (uint16_t)rand();
    ip->flags_offset = 0x0040;
    ip->ttl = (uint8_t)(50 + (rand() % 15));

    if (r < 25) {
        /* UDP DNS Query/Response */
        ip->total_len = 0x3C00; /* 60 bytes (0x003C) */
        ip->protocol = IPPROTO_UDP;
        ip->src_ip = 0x6401A8C0; /* 192.168.1.100 */
        ip->dst_ip = 0x08080808; /* 8.8.8.8 */
        ip->checksum = calc_checksum(buffer + 14, 20);

        UdpHeader *udp = (UdpHeader *)(buffer + 34);
        udp->src_port = 0xD204; /* 1234 */
        udp->dst_port = 0x3500; /* 53 */
        udp->length = 0x2800;   /* 40 bytes */
        udp->checksum = 0;
        return 14 + 20 + 8 + 18;
    }

    /* Normal TCP Web Traffic (HTTP / HTTPS) */
    ip->total_len = 0x2800; /* 40 bytes (20 IP + 20 TCP, excluding 14B Ethernet) -> 0x0028 */
    ip->protocol = IPPROTO_TCP;
    ip->src_ip = 0x6401A8C0; /* 192.168.1.100 */

    /* Randomize destination across popular cloud IPs */
    uint32_t dst_pool[] = { 0x0100000A, 0x0E0E0E8E, 0x14010197, 0x04040808 };
    ip->dst_ip = dst_pool[rand() % 4];
    ip->checksum = calc_checksum(buffer + 14, 20);

    TcpHeader *tcp = (TcpHeader *)(buffer + 34);
    tcp->src_port = (uint16_t)((rand() % 50000) + 1024);
    tcp->dst_port = (rand() % 2 == 0) ? 0x5000 : 0xBB01; /* Port 80 (0x0050) or 443 (0x01BB) */
    tcp->seq_num = (uint32_t)rand();
    tcp->ack_num = (uint32_t)rand();
    tcp->data_offset = 0x50;

    /* Realistic TCP flag distributions */
    uint8_t flags_pool[] = {
        TCP_FLAG_SYN,
        TCP_FLAG_SYN | TCP_FLAG_ACK,
        TCP_FLAG_ACK,
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        TCP_FLAG_FIN | TCP_FLAG_ACK
    };
    tcp->flags = flags_pool[rand() % 5];
    tcp->window_size = 0x0080;
    tcp->checksum = 0x4321;
    tcp->urgent_ptr = 0;

    (void)now_ms;
    return 54;
}
