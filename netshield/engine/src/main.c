#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include "capture.h"

static CaptureEngine g_engine;

static void handle_signal(int sig) {
    (void)sig;
    capture_stop(&g_engine);
}

static void print_usage(const char *prog) {
    fprintf(stderr, "NetShield LDM Microprocessor Inspection Engine\n");
    fprintf(stderr, "Usage: %s [OPTIONS]\n", prog);
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  --simulate             Run in synthetic traffic simulation mode (Default)\n");
    fprintf(stderr, "  --live <interface>     Run promiscuous capture on network interface\n");
    fprintf(stderr, "  --bpf <filter>         Apply Berkeley Packet Filter (e.g. 'tcp port 80')\n");
    fprintf(stderr, "  --help                 Show this help message\n\n");
}

int main(int argc, char *argv[]) {
    /* Set unbuffered stdout so NDJSON streams immediately to Python bridge */
    setvbuf(stdout, NULL, _IONBF, 0);

    CaptureMode mode = CAPTURE_MODE_SIMULATE;
    const char *target = NULL;
    const char *bpf = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--simulate") == 0) {
            mode = CAPTURE_MODE_SIMULATE;
        } else if (strcmp(argv[i], "--live") == 0 && i + 1 < argc) {
            mode = CAPTURE_MODE_LIVE;
            target = argv[++i];
        } else if (strcmp(argv[i], "--bpf") == 0 && i + 1 < argc) {
            bpf = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    if (capture_init(&g_engine, mode, target, bpf) != 0) {
        fprintf(stderr, "{\"type\":\"error\",\"message\":\"Failed to initialize NetShield engine\"}\n");
        return 1;
    }

    /* Announce engine ready to FastAPI backend */
    printf("{\"type\":\"engine_ready\",\"mode\":\"%s\",\"target\":\"%s\",\"arch\":\"x86-64 NASM + C11\"}\n",
           (mode == CAPTURE_MODE_LIVE) ? "live" : "simulate",
           target ? target : "synthetic_bus");
    fflush(stdout);

    capture_run(&g_engine);

    printf("{\"type\":\"engine_stopped\"}\n");
    return 0;
}
