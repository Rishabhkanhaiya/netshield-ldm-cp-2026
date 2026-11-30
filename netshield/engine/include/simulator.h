#ifndef NETSHIELD_SIMULATOR_H
#define NETSHIELD_SIMULATOR_H

#include <stdint.h>
#include <stdbool.h>

typedef enum {
    ATTACK_NONE = 0,
    ATTACK_SYN_FLOOD,
    ATTACK_XMAS_SCAN,
    ATTACK_NULL_SCAN,
    ATTACK_ARP_SPOOF,
    ATTACK_BAD_CHECKSUM,
    ATTACK_UDP_FLOOD
} AttackType;

typedef struct {
    AttackType pending_attack;
    uint32_t   attack_burst_remaining;
    uint64_t   last_periodic_attack_ms;
    bool       auto_attack_enabled;
} SimulatorState;

void simulator_init(SimulatorState *sim);
void simulator_trigger_attack(SimulatorState *sim, const char *attack_name);
int  simulator_generate_packet(SimulatorState *sim, uint8_t *buffer, uint32_t max_len, uint64_t now_ms);

#endif /* NETSHIELD_SIMULATOR_H */
