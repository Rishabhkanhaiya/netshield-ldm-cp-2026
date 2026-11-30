# NetShield — Windows 11 Toolchain & Setup Guide

This guide details the complete setup for building and running **NetShield** on Windows 11 (x86-64), including the NASM assembler, MinGW-w64 C11 compiler, Python FastAPI telemetry bridge, and Vite + React dashboard.

---

## 1. System Requirements & Toolchain Prerequisites

### 1.1 Core Compilers & Runtimes
1. **NASM (Netwide Assembler):**
   ```powershell
   winget install NASM.NASM
   ```
   *Verify installation:* `nasm -v` (Default location: `C:\Users\<User>\AppData\Local\bin\NASM\nasm.exe` or `C:\Program Files\NASM\nasm.exe`).

2. **MinGW-w64 GCC (C11 Compiler):**
   Install via MSYS2 or WinGet:
   ```powershell
   winget install MartinStorsjo.LLVM-MinGW.UCRT
   # or via MSYS2: pacman -S mingw-w64-ucrt-x86_64-gcc
   ```
   *Verify installation:* `gcc --version`

3. **Python 3.11+:**
   Install via python.org or WinGet:
   ```powershell
   winget install Python.Python.3.11
   ```
   *Verify installation:* `py -3.11 --version` or `python --version`

4. **Node.js (v18+ or v20+):**
   ```powershell
   winget install OpenJS.NodeJS
   ```
   *Verify installation:* `node -v` and `npm -v`

---

## 2. Optional: Live Capture via Npcap SDK

NetShield includes a zero-dependency **Synthetic Traffic Simulator & Offline PCAP Bus** so that the entire system can be developed and demonstrated without administrator privileges or campus WiFi restrictions.

If you wish to capture live network interface traffic:
1. Install the **Npcap Driver** with WinPcap API-compatible mode enabled from [npcap.com](https://npcap.com/#download).
2. Download the **Npcap SDK** and extract to `C:\npcap-sdk`.
3. Compile with `-DUSE_NPCAP`:
   ```bash
   make USE_NPCAP=1
   ```

---

## 3. Building the Low-Level Engine

Navigate to the `engine` directory:
```powershell
cd netshield/engine
```

### 3.1 Assemble NASM Object Files (Win64 ABI)
```powershell
nasm -f win64 asm/packet_parser.asm -o asm/packet_parser.obj
nasm -f win64 asm/checksum.asm -o asm/checksum.obj
nasm -f win64 asm/anomaly_mask.asm -o asm/anomaly_mask.obj
nasm -f win64 asm/profiler.asm -o asm/profiler.obj
```

### 3.2 Compile C11 Engine & Link
```powershell
gcc -std=c11 -Wall -Wextra -O2 -Iinclude -c src/benchmark.c -o src/benchmark.o
gcc -std=c11 -Wall -Wextra -O2 -Iinclude -c src/detector.c -o src/detector.o
gcc -std=c11 -Wall -Wextra -O2 -Iinclude -c src/simulator.c -o src/simulator.o
gcc -std=c11 -Wall -Wextra -O2 -Iinclude -c src/capture.c -o src/capture.o
gcc -std=c11 -Wall -Wextra -O2 -Iinclude -c src/pcap_writer.c -o src/pcap_writer.o
gcc -std=c11 -Wall -Wextra -O2 -Iinclude -c src/main.c -o src/main.o

gcc src/main.o src/benchmark.o src/detector.o src/simulator.o src/capture.o src/pcap_writer.o `
    asm/packet_parser.obj asm/checksum.obj asm/anomaly_mask.obj asm/profiler.obj `
    -o netshield_engine.exe -lws2_32
```

### 3.3 Run Unit Tests
```powershell
gcc tests/test_asm_core.o src/benchmark.o asm/packet_parser.obj asm/checksum.obj asm/anomaly_mask.obj asm/profiler.obj -o tests/test_asm_core.exe
.\tests\test_asm_core.exe
```
Expected output: **6 / 6 Tests Passed (100.0%)** demonstrating NASM bitwise header parsing, RFC 1071 checksum verification, TCP anomaly bitmasks, and CPU cycle benchmarking.

---

## 4. Setting up Backend & Frontend

### 4.1 FastAPI Telemetry Bridge
From `netshield/backend`:
```powershell
py -3.11 -m pip install -r requirements.txt
py -3.11 main.py
```
Backend will start on `http://localhost:8000`.

### 4.2 React Vite Monochrome Dashboard
From `netshield/frontend`:
```powershell
npm install
npm run dev
```
Dashboard will start on `http://localhost:5173`.

---

## 5. One-Click Windows Launcher

To start the complete system simultaneously:
```powershell
.\run_netshield.bat
```
This batch script:
1. Verifies `netshield_engine.exe` binary (builds it if missing).
2. Launches FastAPI server on port 8000 in a background process.
3. Spawns Vite development server on port 5173.
4. Opens the default browser to `http://localhost:5173`.
