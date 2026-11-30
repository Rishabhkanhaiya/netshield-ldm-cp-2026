# NetShield — LDM CP 2026
### Real-Time Hardware-Level Packet Sniffer & Microprocessor Anomaly Detection Engine

[![x86-64 NASM](https://img.shields.io/badge/Core-x86--64%20NASM%20Assembly-red.svg)](https://www.nasm.us/)
[![C11](https://img.shields.io/badge/Language-C11%20(MinGW--w64)-blue.svg)](https://en.wikipedia.org/wiki/C11_(C_standard_revision))
[![Microsoft x64 ABI](https://img.shields.io/badge/ABI-Microsoft%20x64-orange.svg)](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI%20%7C%20WebSockets-009688.svg)](https://fastapi.tiangolo.com/)
[![React + Vite](https://img.shields.io/badge/Frontend-React%2018%20%7C%20Tailwind%20CSS-61dafb.svg)](https://reactjs.org/)
[![Course Project](https://img.shields.io/badge/Course-Logic%20Design%20%26%20Microprocessors%20(LDM)-purple.svg)]()

---

## 📌 Overview

**NetShield** is a production-grade, hardware-accelerated **Real-Time Network Packet Sniffer and Anomaly Detection Engine** built specifically for the **Logic Design & Microprocessor (LDM)** engineering course curriculum.

Rather than simulating network security in high-level interpreted runtimes, NetShield executes all time-critical packet dissection, bitwise header extraction, RFC 1071 checksum verification, and cycle-level benchmarking in **real x86-64 NASM Assembly linked with C11 (Microsoft x64 ABI)**.

The engine streams live newline-delimited JSON (NDJSON) telemetry over WebSockets to an asynchronous **FastAPI** bridge and an ultra-clean **Monochrome & Frosted-Glass React (Vite) Dashboard** featuring a dedicated **LDM Bit-Level Register Inspector** and an **Interactive Attack Simulator Bar** for live viva evaluations.

---

## 🏛️ 4-Stage LDM Architecture Pipeline

```
+-----------------------------------------------------------------------------------+
|                            NETSHIELD 4-STAGE PIPELINE                             |
+-----------------------------------------------------------------------------------+
| Stage 1: High-Speed Acquisition (Npcap / Synthetic Bus)                           |
|   -> Raw Ethernet byte buffer [RCX], Frame Length [EDX]                           |
+-----------------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------------+
| Stage 2: x86-64 NASM Assembly Inspection Core (Win64 ABI)                         |
|   - packet_parser.asm: Bitwise extraction (SHR, AND, ROL, BSWAP)                  |
|   - checksum.asm:      RFC 1071 16-bit 1's complement carry-folding (ADD, NOT)    |
|   - anomaly_mask.asm:  Hardware signature bitmasks (TEST, AND, CMP, BTS)          |
|   - profiler.asm:      CPUID-serialized clock cycle measurement (RDTSC/RDTSCP)    |
+-----------------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------------+
| Stage 3: Flow Tracking & Behavioral Detector (C11)                                |
|   - 5-Tuple Open-Addressing Hash Table (1024 concurrent flows with LRU eviction) |
|   - Statistical Zero-Day Tracker: EWMA baseline + Z-Score (|z| > 3.0σ)            |
|   - Wireshark-compatible PCAP Writer (anomalies.pcap)                             |
+-----------------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------------+
| Stage 4: Telemetry Bridge & Glassmorphism Dashboard                               |
|   - Async FastAPI WebSocket server (NDJSON event streaming at 250ms ticks)        |
|   - React + Tailwind Monochrome UI (LDM Bit-Level Inspector, Live Attack Injector)|
+-----------------------------------------------------------------------------------+
```

---

## ⚡ Microprocessor Concepts Implemented

1. **Microsoft x64 Calling Convention (Win64 ABI):**
   - 4-register argument passing: `RCX`, `RDX`, `R8`, `R9`. Return in `RAX`.
   - Uses volatile scratch registers (`RAX, RCX, RDX, R8, R9, R10, R11`) for zero stack spills and maximum throughput.
   - Non-volatile register preservation (`RBX` preserved during `CPUID` serialization).
2. **Network Endianness Conversion (Big-Endian to Little-Endian):**
   - `ROL AX, 8` for 16-bit field swapping (EtherType, Port numbers, Length).
   - `BSWAP EAX` for 32-bit field swapping (TCP Sequence numbers) in a single clock cycle.
3. **Sub-Byte Bitfield Extraction:**
   - IPv4 Version (`SHR R9B, 4`) and Header Length (`AND AL, 0x0F` followed by `SHL EAX, 2` for byte conversion).
4. **RFC 1071 16-bit 1's Complement Checksum Verification:**
   - Real carry-folding loop in registers (`ADD`, `SHR EDX, 16`, `ADD EAX, EDX`, `NOT AX`).
5. **Hardware Signature Bitmask Anomaly Detection:**
   - Evaluates TCP flag byte in register `CL` using `TEST`, `AND`, `CMP`, and `BTS`:
     - `Bit 0` (`0x01`): **NULL Scan** (`flags == 0x00`)
     - `Bit 1` (`0x02`): **Xmas Tree Scan** (`(flags & 0x29) == 0x29` -> FIN+PSH+URG)
     - `Bit 2` (`0x04`): **SYN+FIN Scan** (`(flags & 0x03) == 0x03`)
     - `Bit 3` (`0x08`): **SYN+RST Scan** (`(flags & 0x06) == 0x06`)
     - `Bit 4` (`0x10`): **FIN-only Stealth Scan** (`flags == 0x01`)
6. **Cycle-Level CPU Benchmarking (`CPUID` + `RDTSC`/`RDTSCP`):**
   - Pipeline-serialized cycle measurements proving **~1.8x – 2.3x speedup** in pure NASM Assembly over unoptimized C reference.

---

## 📁 Repository Structure

```text
.
├── netshield/
│   ├── engine/
│   │   ├── asm/
│   │   │   ├── packet_parser.asm   # x86-64 bitwise header parser
│   │   │   ├── checksum.asm        # RFC 1071 carry-folding checksum
│   │   │   ├── anomaly_mask.asm    # Hardware signature bitmasks
│   │   │   └── profiler.asm        # CPUID + RDTSC clock profiler
│   │   ├── include/
│   │   │   ├── asm_core.h          # Assembly prototypes & ParsedHeader layout
│   │   │   ├── protocol.h         # L2/L3/L4 protocol structs & constants
│   │   │   ├── detector.h         # 5-tuple flow & statistical EWMA headers
│   │   │   ├── simulator.h        # Synthetic bus & attack injection types
│   │   │   ├── capture.h          # Live / simulator acquisition state
│   │   │   ├── benchmark.h        # C vs ASM benchmark definitions
│   │   │   └── pcap_writer.h      # Standard PCAP file dump definitions
│   │   ├── src/
│   │   │   ├── main.c             # Engine CLI & entrypoint
│   │   │   ├── capture.c          # Capture loop & non-blocking stdin listener
│   │   │   ├── detector.c         # Flow table, ARP guard & EWMA Z-score
│   │   │   ├── simulator.c        # Synthetic frame generator
│   │   │   ├── benchmark.c        # Pure C baseline reference & timer
│   │   │   └── pcap_writer.c      # Wireshark-compatible binary PCAP writer
│   │   ├── tests/
│   │   │   └── test_asm_core.c    # 100% passing NASM unit test suite
│   │   └── Makefile               # Win64 NASM + MinGW build automation
│   ├── backend/
│   │   ├── main.py                # FastAPI REST & WebSocket server
│   │   ├── engine_bridge.py       # Subprocess bridge & NDJSON broadcaster
│   │   ├── test_e2e.py            # End-to-end integration test suite
│   │   └── requirements.txt       # Python dependencies
│   ├── frontend/
│   │   ├── src/
│   │   │   ├── App.tsx            # Main reactive dashboard container
│   │   │   ├── types.ts           # TypeScript interfaces for telemetry
│   │   │   └── components/
│   │   │       ├── KpiStrip.tsx           # Real-time PPS, Mbps, ASM vs C speedup
│   │   │       ├── TrafficChart.tsx       # Live vector traffic & EWMA Z-score curve
│   │   │       ├── BitInspector.tsx       # LDM 32-bit register breakdown
│   │   │       ├── AlertFeed.tsx          # Real-time threat log with dry-run blocking
│   │   │       └── AttackSimulatorBar.tsx # 1-click viva attack triggers
│   │   ├── package.json
│   │   ├── vite.config.ts
│   │   └── tailwind.config.js
│   └── docs/
│       ├── LDM_ARCHITECTURE.md    # Detailed register tables & formulas for viva
│       └── SETUP_WINDOWS.md       # Windows 11 setup guide
├── run_netshield.bat              # One-click Windows launcher
└── README.md
```

---

## 🚀 Quick Start (Windows 11)

### 1. One-Click Launcher
Double-click `run_netshield.bat` or run:
```powershell
.\run_netshield.bat
```
This automatically compiles the x86-64 NASM engine (if not built), launches the FastAPI WebSocket backend on port 8000, starts the React dashboard on port 5173, and opens your default browser.

### 2. Manual Build & Test
#### Step A: Assemble & Compile NASM Engine
```powershell
cd netshield/engine
make
./tests/test_asm_core.exe
```
Output: **6 / 6 Tests Passed (100.0%)**

#### Step B: Start FastAPI Backend
```powershell
cd netshield/backend
python -m pip install -r requirements.txt
python main.py
```

#### Step C: Start Frontend Dashboard
```powershell
cd netshield/frontend
npm install
npm run dev
```
Open [http://localhost:5173](http://localhost:5173).

---

## 🎓 Viva Demonstration Walkthrough

During your college viva evaluation:
1. **Show KPI Strip:** Point out the live **NASM vs. C Speedup ratio (~1.8x – 2.3x faster)** and cycle metrics measured with `RDTSC`.
2. **Trigger Attacks:** Use the **Attack Simulator Bar** to inject `Xmas Scan`, `NULL Scan`, `SYN Flood`, `ARP Spoof`, or `Bad Checksum`.
3. **Inspect the LDM Bit-Level Inspector:** Click on any packet to demonstrate:
   - Raw hexadecimal octets.
   - 32-bit register breakdown (Version, IHL, Total Length, TTL, Sequence Number).
   - TCP flag bits (`U A P R S F`) tested via true bitmasks.
   - RFC 1071 carry-folding checksum validation checkmark.
4. **Export PCAP:** Click **Export PCAP** to download `anomalies.pcap` and open it live in **Wireshark** to demonstrate legitimate packet capture forensic standards.

---

## 📜 Academic Integrity & License
Designed and developed for the **Logic Design & Microprocessors (LDM)** Course Project (2026).  
Licensed under the [MIT License](LICENSE).
