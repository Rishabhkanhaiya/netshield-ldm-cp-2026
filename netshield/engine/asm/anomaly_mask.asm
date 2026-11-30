; ==============================================================================
; NetShield - LDM Microprocessor Core
; File: anomaly_mask.asm
; Description: Hardware-level TCP signature anomaly bitmask detection
; Target ABI: Microsoft x64 (Win64)
; Calling Convention:
;   RCX = uint8_t tcp_flags (Passed in CL)
; Returns:
;   RAX = uint32_t bitmask of detected signature anomalies:
;         Bit 0 (0x01): NULL Scan (flags == 0x00)
;         Bit 1 (0x02): Xmas Tree Scan ((flags & 0x29) == 0x29 -> FIN+PSH+URG)
;         Bit 2 (0x04): SYN+FIN Illegal Flag Combination ((flags & 0x03) == 0x03)
;         Bit 3 (0x08): SYN+RST Illegal Flag Combination ((flags & 0x06) == 0x06)
;         Bit 4 (0x10): FIN-only Stealth Scan (flags == 0x01)
; ==============================================================================

default rel
section .text
global asm_check_tcp_anomalies

asm_check_tcp_anomalies:
    xor eax, eax                ; Initialize anomaly bitmask to 0
    movzx ecx, cl               ; Zero-extend tcp_flags into ECX

    ; --------------------------------------------------------------------------
    ; 1. Bit 0 (0x01): NULL Scan
    ; Condition: No flags set (flags == 0x00)
    ; --------------------------------------------------------------------------
    test cl, cl
    jnz .check_xmas
    bts eax, 0                  ; Set Bit 0 (0x01)
    ret                         ; If NULL scan, no other flags exist, return early

.check_xmas:
    ; --------------------------------------------------------------------------
    ; 2. Bit 1 (0x02): Xmas Tree Scan
    ; Condition: FIN (0x01) + PSH (0x08) + URG (0x20) == 0x29 all active
    ; --------------------------------------------------------------------------
    mov edx, ecx
    and edx, 0x29               ; Mask FIN | PSH | URG
    cmp edx, 0x29               ; Compare with 0x29
    jne .check_syn_fin
    bts eax, 1                  ; Set Bit 1 (0x02)

.check_syn_fin:
    ; --------------------------------------------------------------------------
    ; 3. Bit 2 (0x04): SYN + FIN Illegal Combination
    ; RFC violation: Connection start and teardown simultaneously
    ; Condition: (flags & 0x03) == 0x03
    ; --------------------------------------------------------------------------
    mov edx, ecx
    and edx, 0x03               ; Mask SYN (0x02) | FIN (0x01)
    cmp edx, 0x03
    jne .check_syn_rst
    bts eax, 2                  ; Set Bit 2 (0x04)

.check_syn_rst:
    ; --------------------------------------------------------------------------
    ; 4. Bit 3 (0x08): SYN + RST Illegal Combination
    ; RFC violation: Connection establishment combined with reset
    ; Condition: (flags & 0x06) == 0x06
    ; --------------------------------------------------------------------------
    mov edx, ecx
    and edx, 0x06               ; Mask SYN (0x02) | RST (0x04)
    cmp edx, 0x06
    jne .check_fin_only
    bts eax, 3                  ; Set Bit 3 (0x08)

.check_fin_only:
    ; --------------------------------------------------------------------------
    ; 5. Bit 4 (0x10): FIN-only Stealth Scan
    ; Port-scanning technique to bypass simple firewalls
    ; Condition: flags == 0x01
    ; --------------------------------------------------------------------------
    cmp cl, 0x01
    jne .done
    bts eax, 4                  ; Set Bit 4 (0x10)

.done:
    ret
