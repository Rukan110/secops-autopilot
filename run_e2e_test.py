import json
import os
import urllib.request

BASE_URL = "http://127.0.0.1:8000"
TOKEN = os.environ["ADMIN_API_TOKEN"]

def post(path: str, payload: dict) -> dict:
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Admin-Token": TOKEN},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=130) as resp:
        return json.loads(resp.read().decode("utf-8"))

print("1. Scanning Clean Control Host (lab-clean-01)...")
clean = post("/api/scans/run", {"asset_id": "lab-clean-01"})
print(f"   -> Clean Host Score: {clean['score']}/100 | Findings: {len(clean['findings'])}")

print("2. Scanning Vulnerable Target Pre-Fix (lab-vuln-01)...")
vuln = post("/api/scans/run", {"asset_id": "lab-vuln-01"})
print(f"   -> Pre-Fix Score: {vuln['score']}/100 | Findings: {len(vuln['findings'])} | Log Anomalies: {len(vuln['log_anomalies'])}")

actions = vuln["recommended_actions"]
print(f"3. Applying {len(actions)} Hardening Actions...")
applied = post("/api/remediate/apply", {"asset_id": "lab-vuln-01", "actions": actions, "dry_run": False})
print("   -> Apply Response:", applied)

batch_id = applied["batch_id"]
print(f"4. Confirming Batch {batch_id}...")
confirmed = post("/api/remediate/confirm", {"asset_id": "lab-vuln-01", "batch_id": batch_id})
print("   -> Confirm Response:", confirmed)

print("5. Independent Post-Fix Re-Verification...")
after = post("/api/scans/run", {"asset_id": "lab-vuln-01"})
print(f"   -> Post-Fix Score: {after['score']}/100 | Findings: {len(after['findings'])}")
