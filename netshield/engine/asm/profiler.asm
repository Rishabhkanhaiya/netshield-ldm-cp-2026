; ==============================================================================
; NetShield - LDM Microprocessor Core
; File: profiler.asm
; Description: CPU cycle-level benchmarking via CPUID and RDTSC / RDTSCP
; Target ABI: Microsoft x64 (Win64)
; Calling Convention:
;   uint64_t asm_rdtsc_start(void) -> returns RAX
;   uint64_t asm_rdtsc_end(void)   -> returns RAX
; ==============================================================================

default rel
section .text
global asm_rdtsc_start
global asm_rdtsc_end

asm_rdtsc_start:
    ; CPUID serializes the instruction pipeline so out-of-order execution
    ; does not pull previous instructions into the measured window.
    ; CPUID modifies RAX, RBX, RCX, RDX. In Win64 ABI, RBX is non-volatile.
    push rbx                    ; Preserve non-volatile RBX (aligns stack to 16 bytes)
    xor eax, eax
    cpuid                       ; Serialize pipeline
    rdtsc                       ; Read Time-Stamp Counter into EDX:EAX
    shl rdx, 32                 ; Shift upper 32 bits into high qword
    or rax, rdx                 ; RAX = 64-bit cycle count
    pop rbx                     ; Restore RBX
    ret

asm_rdtsc_end:
    ; RDTSCP waits until all previous instructions have completed and their
    ; results are globally visible, guaranteeing an accurate end measurement.
    ; It returns TSC in EDX:EAX and TSC_AUX in ECX (all volatile registers).
    rdtscp
    shl rdx, 32
    or rax, rdx                 ; RAX = 64-bit cycle count
    ret
