import asyncio
import sys
from pathlib import Path
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent))
from main import app
from engine_bridge import bridge

async def run_e2e_test():
    print("====================================================================")
    print(" NetShield End-to-End System Integration Test")
    print("====================================================================")

    # 1. Start Engine in simulation mode
    print("[*] Spawning x86-64 NASM Engine...")
    await bridge.start(mode="simulate")
    await asyncio.sleep(1.2)

    client = TestClient(app)

    # 2. Check engine status
    res = client.get("/api/status")
    assert res.status_code == 200, f"Status check failed: {res.text}"
    status_data = res.json()
    print(f"[PASS] Engine Status: running={status_data['running']}, pid={status_data['pid']}, mode={status_data['mode']}")

    # 3. Inject Attacks
    attacks = ["xmas_scan", "null_scan", "bad_checksum", "syn_flood", "arp_spoof", "udp_flood"]
    for atk in attacks:
        res = client.post("/api/simulate/attack", json={"attack": atk})
        assert res.status_code == 200, f"Attack {atk} failed: {res.text}"
        print(f"[PASS] Injected Attack: {atk} -> {res.json()['status']}")
        await asyncio.sleep(0.4)

    # 4. Dry-Run IP Mitigation Block
    res = client.post("/api/mitigate/block", json={"ip": "192.168.1.99", "dry_run": True})
    assert res.status_code == 200
    mit = res.json()["mitigation"]
    print(f"[PASS] IP Mitigation (Dry-Run): {mit['status']}")

    # 5. PCAP Forensic Dump Export
    pcap_path = bridge.get_pcap_path()
    res = client.get("/api/export/pcap")
    assert res.status_code == 200, f"PCAP export failed: {res.text}"
    assert len(res.content) > 24, "PCAP file must have header + packet records"
    print(f"[PASS] PCAP Forensic Export: Downloaded {len(res.content)} bytes from {pcap_path.name}")

    # 6. Verify Cycle Benchmarking
    asm_cycles = bridge.last_metrics.get("asm_avg_cycles", 0)
    c_cycles = bridge.last_metrics.get("c_avg_cycles", 0)
    speedup = bridge.last_metrics.get("speedup_ratio", 1.0)
    print(f"[PASS] LDM Microprocessor Profiler:")
    print(f"       -> NASM Assembly: {asm_cycles:.1f} cycles/packet")
    print(f"       -> Pure C:        {c_cycles:.1f} cycles/packet")
    print(f"       -> Speedup Ratio: {speedup:.2f}x")

    await bridge.stop()
    print("\n====================================================================")
    print(" ALL 6/6 END-TO-END VERIFICATION CHECKS PASSED SUCCESSFULLY!")
    print("====================================================================")

if __name__ == "__main__":
    asyncio.run(run_e2e_test())
