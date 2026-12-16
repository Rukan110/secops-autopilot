import hashlib
import hmac
import json
import os
import socket
import threading
import time
from enum import Enum
from typing import Any, Dict, List, Optional
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI()
HMAC_KEY = os.environ["SECOPS_AGENT_HMAC_KEY"].encode("utf-8")
INTERNAL_TOKEN = os.environ["REMEDIATOR_INTERNAL_TOKEN"]
SOCK_PATH = "/var/run/secops/apply.sock"

_last_relayed_token: Optional[int] = None
_relay_lock = threading.Lock()

class AllowedAction(str, Enum):
    SSH_DISABLE_ROOT_LOGIN = "ssh.disable_root_login"
    SSH_DISABLE_PASSWORD_AUTH = "ssh.disable_password_auth"
    NGINX_HIDE_VERSION = "nginx.server_tokens_off"
    NGINX_ADD_SECURITY_HEADERS = "nginx.add_security_headers"
    NGINX_ENFORCE_TLS12 = "nginx.enforce_tls12"
    REDIS_ENABLE_AUTH = "redis.enable_auth"
    REMOVE_EXPOSED_SECRETS = "web.remove_exposed_secrets"
    FW_DEFAULT_DENY_KEEP_SSH = "fw.default_deny_keep_ssh"

def verify_api_caller(authorization: str = Header(default="")) -> None:
    expected = f"Bearer {INTERNAL_TOKEN}"
    if not INTERNAL_TOKEN or not hmac.compare_digest(authorization.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(status_code=401, detail="unauthorized_caller")

class RelayRequest(BaseModel):
    command: str
    batch_id: str
    fencing_token: int
    actions: List[AllowedAction] = []
    dry_run: bool = True

@app.post("/relay", dependencies=[Depends(verify_api_caller)])
def sign_and_relay(req: RelayRequest) -> Dict[str, Any]:
    global _last_relayed_token
    if req.command not in ("APPLY", "CONFIRM"):
        raise HTTPException(status_code=400, detail="invalid_command")

    with _relay_lock:
        last = _last_relayed_token
        if last is not None and not (last < req.fencing_token <= last + 1000):
            raise HTTPException(status_code=400, detail="fencing_token_out_of_window")

        act_strs = [] if req.command == "CONFIRM" else [a.value for a in req.actions]
        dry = False if req.command == "CONFIRM" else req.dry_run
        exp = time.time() + 30.0
        canon = json.dumps(
            {"b": req.batch_id, "a": act_strs, "t": req.fencing_token, "c": req.command, "d": dry, "e": exp},
            sort_keys=True,
            separators=(",", ":"),
        )
        mac = hmac.new(HMAC_KEY, canon.encode("utf-8"), hashlib.sha256).hexdigest()
        payload = {
            "command": req.command,
            "batch_id": req.batch_id,
            "fencing_token": req.fencing_token,
            "actions": act_strs,
            "dry_run": dry,
            "exp": exp,
            "mac": mac,
        }
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(120.0)
            s.connect(SOCK_PATH)
            s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            buf = bytearray()
            while b"\n" not in buf:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            resp = json.loads(buf.decode("utf-8").strip())
            if resp.get("status") not in ("rejected", "error", "dry_run_ok"):
                _last_relayed_token = req.fencing_token
            return resp
