#include "pcap_writer.h"
#include <string.h>

int pcap_writer_open(PcapWriter *writer, const char *filepath) {
    if (!writer || !filepath) return -1;
    memset(writer, 0, sizeof(*writer));
    strncpy(writer->filepath, filepath, sizeof(writer->filepath) - 1);

    writer->fp = fopen(filepath, "wb");
    if (!writer->fp) {
        return -1;
    }

    PcapFileHeader hdr;
    hdr.magic_number = 0xa1b2c3d4;
    hdr.version_major = 2;
    hdr.version_minor = 4;
    hdr.thiszone = 0;
    hdr.sigfigs = 0;
    hdr.snaplen = 65535;
    hdr.network = 1; /* LINKTYPE_ETHERNET */

    if (fwrite(&hdr, sizeof(hdr), 1, writer->fp) != 1) {
        fclose(writer->fp);
        writer->fp = NULL;
        return -2;
    }

    fflush(writer->fp);
    return 0;
}

int pcap_writer_write(PcapWriter *writer, const uint8_t *packet, uint32_t len, uint64_t timestamp_ms) {
    if (!writer || !writer->fp || !packet || len == 0) return -1;

    PcapPacketHeader ph;
    ph.ts_sec = (uint32_t)(timestamp_ms / 1000);
    ph.ts_usec = (uint32_t)((timestamp_ms % 1000) * 1000);
    ph.incl_len = len;
    ph.orig_len = len;

    if (fwrite(&ph, sizeof(ph), 1, writer->fp) != 1) return -2;
    if (fwrite(packet, 1, len, writer->fp) != len) return -3;

    writer->packets_written++;
    fflush(writer->fp);
    return 0;
}

void pcap_writer_close(PcapWriter *writer) {
    if (writer && writer->fp) {
        fflush(writer->fp);
        fclose(writer->fp);
        writer->fp = NULL;
    }
}
