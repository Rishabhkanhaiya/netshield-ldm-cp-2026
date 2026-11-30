#include "capture.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <conio.h>
static uint64_t get_time_ms(void) {
    return (uint64_t)GetTickCount64();
}
static void platform_sleep_ms(uint32_t ms) {
    Sleep(ms);
}
static void check_stdin_commands(SimulatorState *sim) {
    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    DWORD bytesAvail = 0;

    /* Check if piped from Python subprocess */
    if (PeekNamedPipe(hStdin, NULL, 0, NULL, &bytesAvail, NULL) && bytesAvail > 0) {
        char buf[256];
        DWORD bytesRead = 0;
        if (ReadFile(hStdin, buf, sizeof(buf) - 1, &bytesRead, NULL) && bytesRead > 0) {
            buf[bytesRead] = '\0';
            char *line = strtok(buf, "\r\n");
            while (line) {
                if (strncmp(line, "ATTACK:", 7) == 0) {
                    simulator_trigger_attack(sim, line + 7);
                }
                line = strtok(NULL, "\r\n");
            }
        }
    } else if (GetFileType(hStdin) == FILE_TYPE_CHAR) {
        /* Interactive console */
        if (_kbhit()) {
            int ch = _getch();
            if (ch == '1') simulator_trigger_attack(sim, "syn_flood");
            if (ch == '2') simulator_trigger_attack(sim, "xmas_scan");
            if (ch == '3') simulator_trigger_attack(sim, "null_scan");
            if (ch == '4') simulator_trigger_attack(sim, "arp_spoof");
            if (ch == '5') simulator_trigger_attack(sim, "bad_checksum");
            if (ch == '6') simulator_trigger_attack(sim, "udp_flood");
        }
    }
}
#else
#include <unistd.h>
#include <time.h>
#include <sys/time.h>
static uint64_t get_time_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)(tv.tv_sec * 1000 + tv.tv_usec / 1000);
}
static void platform_sleep_ms(uint32_t ms) {
    usleep(ms * 1000);
}
static void check_stdin_commands(SimulatorState *sim) {
    (void)sim;
}
#endif

#ifdef USE_NPCAP
#include <pcap.h>
static pcap_t *g_pcap_handle = NULL;
#endif

int capture_init(CaptureEngine *engine, CaptureMode mode, const char *target, const char *bpf) {
    if (!engine) return -1;
    memset(engine, 0, sizeof(*engine));

    engine->mode = mode;
    engine->running = false;

    if (target) {
        if (mode == CAPTURE_MODE_LIVE) {
            strncpy(engine->device_name, target, sizeof(engine->device_name) - 1);
        } else if (mode == CAPTURE_MODE_OFFLINE_PCAP) {
            strncpy(engine->pcap_file, target, sizeof(engine->pcap_file) - 1);
        }
    }

    if (bpf) {
        strncpy(engine->bpf_filter, bpf, sizeof(engine->bpf_filter) - 1);
    }

    simulator_init(&engine->sim);
    detector_init(&engine->detector);

    return 0;
}

void capture_stop(CaptureEngine *engine) {
    if (engine) {
        engine->running = false;
#ifdef USE_NPCAP
        if (g_pcap_handle) {
            pcap_breakloop(g_pcap_handle);
        }
#endif
    }
}

void capture_run(CaptureEngine *engine) {
    if (!engine) return;
    engine->running = true;

    uint64_t last_tick_ms = get_time_ms();
    uint8_t packet_buffer[2048];

    /* -------------------------------------------------------------------------
     * Mode 1: Live Capture (when compiled with -DUSE_NPCAP)
     * ------------------------------------------------------------------------- */
#ifdef USE_NPCAP
    if (engine->mode == CAPTURE_MODE_LIVE) {
        char errbuf[PCAP_ERRBUF_SIZE];
        g_pcap_handle = pcap_open_live(engine->device_name, 65536, 1, 1000, errbuf);
        if (!g_pcap_handle) {
            fprintf(stderr, "{\"type\":\"error\",\"message\":\"Failed to open live interface: %s\"}\n", errbuf);
            fflush(stderr);
            return;
        }

        if (engine->bpf_filter[0] != '\0') {
            struct bpf_program fp;
            if (pcap_compile(g_pcap_handle, &fp, engine->bpf_filter, 1, PCAP_NETMASK_UNKNOWN) == 0) {
                pcap_setfilter(g_pcap_handle, &fp);
                pcap_freecode(&fp);
            }
        }

        struct pcap_pkthdr *header;
        const u_char *pkt_data;

        while (engine->running) {
            int res = pcap_next_ex(g_pcap_handle, &header, &pkt_data);
            uint64_t now_ms = get_time_ms();

            if (res == 1) {
                detector_process_packet(&engine->detector, pkt_data, header->caplen, now_ms);
            }

            if (now_ms - last_tick_ms >= 250) {
                detector_tick_250ms(&engine->detector, now_ms);
                last_tick_ms = now_ms;
            }
        }

        pcap_close(g_pcap_handle);
        g_pcap_handle = NULL;
        return;
    }
#endif

    /* -------------------------------------------------------------------------
     * Mode 2: High-Fidelity Synthetic Simulation / Offline Mode
     * ------------------------------------------------------------------------- */
    while (engine->running) {
        uint64_t now_ms = get_time_ms();

        /* Check for inbound attack injection commands from Python backend */
        check_stdin_commands(&engine->sim);

        /* Generate realistic frame */
        int pkt_len = simulator_generate_packet(&engine->sim, packet_buffer, sizeof(packet_buffer), now_ms);
        if (pkt_len > 0) {
            detector_process_packet(&engine->detector, packet_buffer, (uint32_t)pkt_len, now_ms);
        }

        /* 250ms Telemetry Tick */
        if (now_ms - last_tick_ms >= 250) {
            detector_tick_250ms(&engine->detector, now_ms);
            last_tick_ms = now_ms;
        }

        /* Throttle packet generation to ~40-60 pps during normal traffic, faster during attack bursts */
        if (engine->sim.attack_burst_remaining > 0) {
            platform_sleep_ms(3);  /* Fast burst */
        } else {
            platform_sleep_ms(18); /* ~55 pps smooth baseline */
        }
    }
}
