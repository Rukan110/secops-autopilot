import hmac
import ipaddress
import json
import os
import sys
import urllib.request
import uuid
from typing import Any, Dict, List

import redis
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

sys.path.extend(["/app", "/scanner", "/blue"])
from contracts import Finding, HardeningAction, compute_hardening_score, select_remediation_actions

app = FastAPI(title="SecOps Autopilot API", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
ADMIN_API_TOKEN = os.environ.get("ADMIN_API_TOKEN", "")
REMEDIATOR_TOKEN = os.environ.get("REMEDIATOR_INTERNAL_TOKEN", "")
REMEDIATOR_URL = os.environ.get("REMEDIATOR_URL", "http://remediator-worker:8001")
ALLOWED_CIDRS = [ipaddress.ip_network(c.strip()) for c in os.environ.get("ALLOWED_LAB_CIDRS", "172.28.1.0/24").split(",") if c.strip()]
ENABLE_REMEDIATION = os.environ.get("ENABLE_REMEDIATION", "false").lower() == "true"

rdb = redis.Redis.from_url(REDIS_URL, decode_responses=True)

APPROVED_ASSETS: Dict[str, Dict[str, str]] = {
    "lab-vuln-01": {"name": "Vulnerable Lab Target", "ip": "172.28.1.10"},
    "lab-clean-01": {"name": "Clean Control Host", "ip": "172.28.1.20"},
}

def require_admin(x_admin_token: str = Header(default="")) -> None:
    if not ADMIN_API_TOKEN or not hmac.compare_digest(x_admin_token.encode(), ADMIN_API_TOKEN.encode()):
        raise HTTPException(status_code=401, detail="unauthorized")

def _relay_to_remediator(payload: Dict[str, Any]) -> Dict[str, Any]:
    req = urllib.request.Request(
        f"{REMEDIATOR_URL}/relay",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {REMEDIATOR_TOKEN}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=125.0) as resp:
        return json.loads(resp.read().decode("utf-8"))

def _acquire_lease(asset_id: str, ttl: int = 60) -> int:
    if not rdb.set(f"secops:lock:{asset_id}", "locked", nx=True, ex=ttl):
        raise HTTPException(status_code=409, detail="asset_operation_in_progress")
    return int(rdb.incr(f"secops:fencing:{asset_id}"))

def _release_lease(asset_id: str) -> None:
    rdb.delete(f"secops:lock:{asset_id}")

class ScanReq(BaseModel):
    asset_id: str

class FixReq(BaseModel):
    asset_id: str
    batch_id: str | None = None
    actions: List[HardeningAction] = []
    dry_run: bool = True

@app.get("/api/assets", dependencies=[Depends(require_admin)])
def list_assets() -> Dict[str, Any]:
    return {"assets": APPROVED_ASSETS}

@app.post("/api/scans/run", dependencies=[Depends(require_admin)])
def run_scan(req: ScanReq) -> Dict[str, Any]:
    if req.asset_id not in APPROVED_ASSETS:
        raise HTTPException(status_code=403, detail="unapproved_asset_id")
    target_ip = APPROVED_ASSETS[req.asset_id]["ip"]
    ip_obj = ipaddress.ip_address(target_ip)
    if not any(ip_obj in net for net in ALLOWED_CIDRS):
        raise HTTPException(status_code=403, detail="target_outside_allowed_lab_cidrs")

    _acquire_lease(req.asset_id, ttl=90)
    try:
        from postconditions import run_full_independent_audit
        from log_triage import analyze_logs
        from intelligence import build_deterministic_attack_graph, generate_grounded_narrative

        raw_findings = run_full_independent_audit(target_ip)
        validated = [Finding(**f) for f in raw_findings]
        score = compute_hardening_score(validated)
        rec_actions = [a.value for a in select_remediation_actions(validated)]
        logs = analyze_logs() if req.asset_id == "lab-vuln-01" else []
        graph = build_deterministic_attack_graph(raw_findings, logs)
        narrative = generate_grounded_narrative(raw_findings, score_before=score)

        return {
            "asset_id": req.asset_id,
            "target_ip": target_ip,
            "score": score,
            "findings": [f.model_dump() for f in validated],
            "recommended_actions": rec_actions,
            "log_anomalies": logs,
            "attack_graph": graph,
            "narrative": narrative,
        }
    finally:
        _release_lease(req.asset_id)

@app.post("/api/remediate/apply", dependencies=[Depends(require_admin)])
def apply_fix(req: FixReq) -> Dict[str, Any]:
    if not ENABLE_REMEDIATION or req.asset_id != "lab-vuln-01":
        raise HTTPException(status_code=403, detail="remediation_restricted_to_lab_vuln_01")
    token = _acquire_lease(req.asset_id, ttl=125)
    try:
        batch_id = req.batch_id or str(uuid.uuid4())
        return _relay_to_remediator({
            "command": "APPLY",
            "batch_id": batch_id,
            "fencing_token": token,
            "actions": [a.value for a in req.actions],
            "dry_run": req.dry_run,
        })
    finally:
        _release_lease(req.asset_id)

@app.post("/api/remediate/confirm", dependencies=[Depends(require_admin)])
def confirm_fix(req: FixReq) -> Dict[str, Any]:
    if not req.batch_id:
        raise HTTPException(status_code=400, detail="missing_batch_id")
    token = _acquire_lease(req.asset_id, ttl=30)
    try:
        return _relay_to_remediator({
            "command": "CONFIRM",
            "batch_id": req.batch_id,
            "fencing_token": token,
            "actions": [],
            "dry_run": False,
        })
    finally:
        _release_lease(req.asset_id)
