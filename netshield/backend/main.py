import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from engine_bridge import bridge

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Automatically spawn NetShield Engine on startup in simulation mode
    await bridge.start(mode="simulate")
    yield
    await bridge.stop()

app = FastAPI(
    title="NetShield LDM Telemetry Backend",
    version="1.0.0",
    description="Real-time telemetry, LDM microprocessor bit-inspection, and attack simulator bridge",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ModeRequest(BaseModel):
    mode: str = "simulate" # "simulate" or "live"
    interface: Optional[str] = None

class AttackRequest(BaseModel):
    attack: str # "syn_flood", "xmas_scan", "null_scan", "arp_spoof", "bad_checksum", "udp_flood"

class BlockRequest(BaseModel):
    ip: str
    dry_run: bool = True

@app.get("/api/status")
async def get_status():
    return {
        "running": bridge.running,
        "mode": bridge.mode,
        "interface": bridge.interface,
        "pid": bridge.process.pid if bridge.process else None,
        "active_ws_clients": len(bridge.active_websockets),
        "total_threats": bridge.last_metrics.get("total_threats", 0),
        "blocked_ips_count": len(bridge.blocked_ips)
    }

@app.post("/api/mode")
async def switch_mode(req: ModeRequest):
    if req.mode not in ("simulate", "live"):
        raise HTTPException(status_code=400, detail="Invalid mode. Must be 'simulate' or 'live'")
    await bridge.start(mode=req.mode, interface=req.interface)
    return {"status": "ok", "mode": req.mode, "interface": req.interface}

@app.post("/api/simulate/attack")
async def inject_attack(req: AttackRequest):
    valid_attacks = {"syn_flood", "xmas_scan", "null_scan", "arp_spoof", "bad_checksum", "udp_flood"}
    if req.attack not in valid_attacks:
        raise HTTPException(status_code=400, detail=f"Unknown attack. Must be one of: {list(valid_attacks)}")
    success = bridge.trigger_attack(req.attack)
    return {"status": "ok" if success else "failed", "injected_attack": req.attack}

@app.get("/api/export/pcap")
async def export_pcap():
    pcap_path = bridge.get_pcap_path()
    if not pcap_path.exists() or pcap_path.stat().st_size == 0:
        raise HTTPException(status_code=404, detail="No anomaly PCAP captured yet. Trigger attacks first!")
    return FileResponse(
        path=str(pcap_path),
        media_type="application/vnd.tcpdump.pcap",
        filename="netshield_anomalies.pcap"
    )

@app.post("/api/mitigate/block")
async def block_ip(req: BlockRequest):
    result = bridge.block_ip(req.ip, dry_run=req.dry_run)
    return {"status": "ok", "mitigation": result}

@app.get("/api/mitigate/list")
async def list_blocks():
    return {"blocked_ips": bridge.blocked_ips}

@app.websocket("/ws/telemetry")
async def websocket_telemetry(websocket: WebSocket):
    await websocket.accept()
    bridge.active_websockets.add(websocket)

    # Immediately push initial state snapshots so UI renders immediately
    try:
        await websocket.send_json({
            "type": "init_snapshot",
            "metrics": bridge.last_metrics,
            "metrics_history": list(bridge.metrics_history),
            "recent_alerts": list(bridge.alerts_history),
            "recent_packets": list(bridge.packet_samples)
        })

        while True:
            # Keep socket alive and accept potential client pings
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        bridge.active_websockets.discard(websocket)
    except Exception:
        bridge.active_websockets.discard(websocket)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=False)
