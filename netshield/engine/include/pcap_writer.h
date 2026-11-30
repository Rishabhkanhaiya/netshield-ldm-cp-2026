#ifndef NETSHIELD_PCAP_WRITER_H
#define NETSHIELD_PCAP_WRITER_H

#include <stdint.h>
#include <stdio.h>

#pragma pack(push, 1)

typedef struct {
    uint32_t magic_number;   /* 0xa1b2c3d4 */
    uint16_t version_major;  /* 2 */
    uint16_t version_minor;  /* 4 */
    int32_t  thiszone;       /* GMT to local correction */
    uint32_t sigfigs;        /* accuracy of timestamps */
    uint32_t snaplen;        /* max length of captured packets, in octets */
    uint32_t network;        /* data link type (1 = LINKTYPE_ETHERNET) */
} PcapFileHeader;

typedef struct {
    uint32_t ts_sec;         /* timestamp seconds */
    uint32_t ts_usec;        /* timestamp microseconds */
    uint32_t incl_len;       /* number of octets of packet saved in file */
    uint32_t orig_len;       /* actual length of packet */
} PcapPacketHeader;

#pragma pack(pop)

typedef struct {
    FILE *fp;
    char filepath[256];
    uint32_t packets_written;
} PcapWriter;

int  pcap_writer_open(PcapWriter *writer, const char *filepath);
int  pcap_writer_write(PcapWriter *writer, const uint8_t *packet, uint32_t len, uint64_t timestamp_ms);
void pcap_writer_close(PcapWriter *writer);

#endif /* NETSHIELD_PCAP_WRITER_H */
