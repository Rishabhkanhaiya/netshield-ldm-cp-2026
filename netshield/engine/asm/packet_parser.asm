; ==============================================================================
; NetShield - LDM Microprocessor Core
; File: packet_parser.asm
; Description: High-speed x86-64 bitwise Ethernet/IPv4/TCP packet header parser
; Target ABI: Microsoft x64 (Win64)
; Calling Convention:
;   RCX = const uint8_t *buf   (Raw packet frame pointer)
;   EDX = uint32_t len         (Packet length in bytes)
;   R8  = ParsedHeader *out    (Pointer to output struct)
; Returns:
;   RAX = 0 on success, negative error code on failure:
;        -1 = Frame truncated (< 14 bytes for Ethernet)
;        -2 = Non-IPv4 EtherType
;        -3 = Truncated/corrupted IPv4 header (< 20 bytes or invalid IHL)
;        -4 = Not TCP protocol (e.g. UDP/ICMP)
;        -5 = Truncated TCP header (< 20 bytes)
; ==============================================================================

default rel
section .text
global asm_parse_ipv4_tcp

asm_parse_ipv4_tcp:
    ; --------------------------------------------------------------------------
    ; 1. Ethernet Header Inspection (14 bytes)
    ; --------------------------------------------------------------------------
    cmp edx, 14
    jb .err_short_eth           ; Length < 14 bytes

    ; Extract EtherType (Bytes 12-13, Network Byte Order -> Big Endian)
    ; ROL AX, 8 swaps bytes to Host Byte Order (Little Endian)
    movzx eax, word [rcx + 12]
    rol ax, 8
    mov [r8 + 0], ax            ; out->eth_type

    cmp ax, 0x0800              ; Check for IPv4 EtherType (0x0800)
    jne .err_not_ipv4

    ; --------------------------------------------------------------------------
    ; 2. IPv4 Header Inspection (Offset 14, Min 20 bytes)
    ; --------------------------------------------------------------------------
    cmp edx, 34                 ; 14 (Ethernet) + 20 (Min IPv4) = 34
    jb .err_short_ip

    ; Byte 14: High 4 bits = Version, Low 4 bits = IHL (32-bit words)
    movzx eax, byte [rcx + 14]
    mov r9b, al
    shr r9b, 4                  ; R9B = IP Version (Bitwise shift right by 4)
    mov [r8 + 2], r9b           ; out->ip_version

    cmp r9b, 4
    jne .err_short_ip           ; Not IPv4 version

    and al, 0x0F                ; AL = IHL (Bitwise mask lowest 4 bits)
    mov [r8 + 3], al            ; out->ip_ihl

    cmp al, 5                   ; Minimum IHL is 5 (5 * 4 = 20 bytes)
    jb .err_short_ip

    ; Calculate IHL in bytes: R10D = IHL * 4 (Bitwise SHL by 2)
    movzx r10d, al
    shl r10d, 2                 ; R10D = ihl_bytes (typically 20)

    ; Verify packet length accommodates full IPv4 header (14 + ihl_bytes)
    lea eax, [r10 + 14]
    cmp edx, eax
    jb .err_short_ip

    ; Total Length (Bytes 16-17: IP Header Offset 2)
    movzx eax, word [rcx + 16]
    rol ax, 8
    mov [r8 + 4], ax            ; out->ip_total_len

    ; TTL (Byte 22: IP Header Offset 8)
    mov al, byte [rcx + 22]
    mov [r8 + 6], al            ; out->ip_ttl

    ; Protocol (Byte 23: IP Header Offset 9)
    mov al, byte [rcx + 23]
    mov [r8 + 7], al            ; out->ip_proto

    ; Header Checksum (Bytes 24-25: IP Header Offset 10)
    movzx eax, word [rcx + 24]
    rol ax, 8
    mov [r8 + 26], ax           ; out->ip_checksum

    ; Source IP (Bytes 26-29: IP Header Offset 12, 32-bit network order)
    mov eax, dword [rcx + 26]
    mov [r8 + 8], eax           ; out->src_ip

    ; Destination IP (Bytes 30-33: IP Header Offset 16, 32-bit network order)
    mov eax, dword [rcx + 30]
    mov [r8 + 12], eax          ; out->dst_ip

    ; Verify Protocol == 6 (TCP)
    cmp byte [r8 + 7], 6
    jne .err_not_tcp

    ; --------------------------------------------------------------------------
    ; 3. TCP Header Inspection
    ; TCP Header Start Offset = 14 + ihl_bytes (R11 = 14 + R10)
    ; --------------------------------------------------------------------------
    lea r11d, [r10 + 14]        ; R11D = offset to TCP header

    ; Verify packet length accommodates minimum TCP header (R11 + 20)
    lea eax, [r11 + 20]
    cmp edx, eax
    jb .err_short_tcp

    ; TCP Source Port (Offset R11 + 0, 16-bit big endian)
    movzx eax, word [rcx + r11]
    rol ax, 8
    mov [r8 + 16], ax           ; out->src_port

    ; TCP Destination Port (Offset R11 + 2, 16-bit big endian)
    movzx eax, word [rcx + r11 + 2]
    rol ax, 8
    mov [r8 + 18], ax           ; out->dst_port

    ; TCP Sequence Number (Offset R11 + 4, 32-bit big endian)
    ; BSWAP reverses byte order from network to host
    mov eax, dword [rcx + r11 + 4]
    bswap eax
    mov [r8 + 20], eax          ; out->tcp_seq

    ; TCP Data Offset (Offset R11 + 12, upper 4 bits)
    movzx eax, byte [rcx + r11 + 12]
    shr al, 4                   ; Shift out lower 4 reserved bits
    mov [r8 + 25], al           ; out->tcp_offset

    ; TCP Flags (Offset R11 + 13: URG, ACK, PSH, RST, SYN, FIN)
    mov al, byte [rcx + r11 + 13]
    mov [r8 + 24], al           ; out->tcp_flags

    ; --------------------------------------------------------------------------
    ; 4. Payload Length Calculation
    ; payload_len = ip_total_len - ihl_bytes - (tcp_offset * 4)
    ; If ip_total_len was passed as the total frame length (ip_total_len == edx),
    ; accurately exclude the 14-byte Ethernet header first.
    ; --------------------------------------------------------------------------
    movzx eax, word [r8 + 4]    ; EAX = ip_total_len
    cmp eax, edx                ; Check if ip_total_len equals raw frame length
    jne .not_full_frame
    sub eax, 14                 ; Exclude 14-byte Ethernet header
.not_full_frame:
    sub eax, r10d               ; EAX -= ihl_bytes
    movzx r9d, byte [r8 + 25]   ; R9D = tcp_offset
    shl r9d, 2                  ; R9D = tcp_header_len in bytes
    sub eax, r9d                ; EAX -= tcp_header_len
    jnc .payload_ok
    xor eax, eax                ; If underflow (malformed total_len), clamp to 0
.payload_ok:
    mov [r8 + 28], ax           ; out->payload_len

    ; Success return
    xor eax, eax                ; RAX = 0
    ret

.err_short_eth:
    mov eax, -1
    ret

.err_not_ipv4:
    mov eax, -2
    ret

.err_short_ip:
    mov eax, -3
    ret

.err_not_tcp:
    mov eax, -4
    ret

.err_short_tcp:
    mov eax, -5
    ret
