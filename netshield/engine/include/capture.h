#ifndef NETSHIELD_CAPTURE_H
#define NETSHIELD_CAPTURE_H

#include <stdint.h>
#include <stdbool.h>
#include "detector.h"
#include "simulator.h"

typedef enum {
    CAPTURE_MODE_SIMULATE = 0,
    CAPTURE_MODE_LIVE,
    CAPTURE_MODE_OFFLINE_PCAP
} CaptureMode;

typedef struct {
    CaptureMode    mode;
    char           device_name[128];
    char           pcap_file[256];
    char           bpf_filter[128];
    bool           running;
    SimulatorState sim;
    DetectorState  detector;
} CaptureEngine;

int  capture_init(CaptureEngine *engine, CaptureMode mode, const char *target, const char *bpf);
void capture_run(CaptureEngine *engine);
void capture_stop(CaptureEngine *engine);

#endif /* NETSHIELD_CAPTURE_H */
