import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import time
from contextlib import contextmanager
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List

SOCKET_PATH = "/var/run/secops/apply.sock"
ALLOWED_CLIENT_GID = 1050
STATE_DIR = Path("/var/lib/secops_agent")
LOCK_FILE = STATE_DIR / "state.lock"
TOKEN_FILE = STATE_DIR / "last_fencing_token.txt"
JOURNAL_FILE = STATE_DIR / "tx_journal.json"
AUDIT_FILE = STATE_DIR / "audit.jsonl"
BATCHES_DIR = STATE_DIR / "batches"
REDIS_SECRET_FILE = STATE_DIR / "redis_auth.secret"

SUBPROCESS_TIMEOUT = 20
CLOCK_SKEW_GRACE_SEC = 10.0
MAX_REQUEST_TTL_SEC = 60.0
MAX_RETAINED_BATCHES = 20
UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

class RollbackError(RuntimeError):
    pass

class CorruptStateError(RuntimeError):
    pass

def get_hmac_key() -> bytes:
    raw = os.environ.get("SECOPS_AGENT_HMAC_KEY", "")
    if len(raw) < 32:
        raise RuntimeError("missing_or_weak_hmac_key")
    return raw.encode("utf-8")

class HardeningAction(str, Enum):
    SSH_DISABLE_ROOT_LOGIN = "ssh.disable_root_login"
    SSH_DISABLE_PASSWORD_AUTH = "ssh.disable_password_auth"
    NGINX_HIDE_VERSION = "nginx.server_tokens_off"
    NGINX_ADD_SECURITY_HEADERS = "nginx.add_security_headers"
    NGINX_ENFORCE_TLS12 = "nginx.enforce_tls12"
    REDIS_ENABLE_AUTH = "redis.enable_auth"
    REMOVE_EXPOSED_SECRETS = "web.remove_exposed_secrets"
    FW_DEFAULT_DENY_KEEP_SSH = "fw.default_deny_keep_ssh"

MANAGED_FILES = [
    "/etc/ssh/sshd_config.d/00-secops.conf",
    "/etc/nginx/conf.d/00-secops.conf",
    "/etc/nginx/nginx.conf",
    "/etc/redis/redis.conf",
    "/var/www/html/.env",
    "/var/www/html/.git/config",
    str(REDIS_SECRET_FILE),
]

_lock_held = False

@contextmanager
def locked():
    global _lock_held
    if _lock_held:
        raise RuntimeError("nested_lock_acquire")
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    fd = os.open(str(LOCK_FILE), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        _lock_held = True
        yield
    finally:
        _lock_held = False
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)

def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    total = 0
    while total < len(data):
        written = os.write(fd, view[total:])
        if written <= 0:
            raise OSError("short_write_failed")
        total += written

def _fsync_dir(directory: Path) -> None:
    fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def atomic_write(path: Path, content: str, mode: int = 0o600, uid: int = 0, gid: int = 0) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            _write_all(fd, content.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp, mode)
        os.chown(tmp, uid, gid)
        os.replace(tmp, path)
        _fsync_dir(path.parent)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise

def atomic_copy_secure(src: Path, dst: Path, final_mode: int, uid: int = 0, gid: int = 0) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f".{dst.name}.{secrets.token_hex(4)}.copy")
    data = src.read_bytes()
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp, final_mode)
        os.chown(tmp, uid, gid)
        os.replace(tmp, dst)
        _fsync_dir(dst.parent)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise

def _run(cmd: List[str], input_text: str | None = None, timeout: int = SUBPROCESS_TIMEOUT) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=input_text, text=True, capture_output=True, timeout=timeout, check=True)

def audit_log(entry: Dict[str, Any]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    entry["ts"] = time.time()
    fd = os.open(str(AUDIT_FILE), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        _write_all(fd, (json.dumps(entry) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)

def emit_critical_alert(event: str, batch_id: str, reason: str) -> None:
    audit_log({"severity": "CRITICAL_ALERT", "event": event, "batch_id": batch_id, "reason": reason})

def _quarantine_corrupt_file(path: Path, label: str) -> None:
    qpath = path.with_name(f"{path.name}.corrupt.{int(time.time())}")
    if path.exists():
        os.replace(path, qpath)
        _fsync_dir(path.parent)
    emit_critical_alert("corrupt_state_quarantined", "none", f"{label}:{qpath.name}")

def safe_batch_dir(batch_id: Any) -> Path:
    if not isinstance(batch_id, str) or not UUID4_RE.match(batch_id):
        raise ValueError("invalid_batch_uuid")
    BATCHES_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(BATCHES_DIR, 0o700)
    base = BATCHES_DIR.resolve()
    target = (BATCHES_DIR / batch_id).resolve()
    if not target.is_relative_to(base) or target == base:
        raise ValueError("batch_path_traversal")
    return target

def get_last_token() -> int:
    if not TOKEN_FILE.exists():
        if JOURNAL_FILE.exists():
            raise CorruptStateError("fencing_token_missing_fail_closed")
        return 0
    try:
        raw = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if not re.fullmatch(r"[0-9]+", raw):
            raise ValueError("invalid_token_digits")
        return int(raw)
    except Exception as exc:
        _quarantine_corrupt_file(TOKEN_FILE, "token_file")
        raise CorruptStateError("corrupt_token_file") from exc

def save_token_atomic(token: int) -> None:
    atomic_write(TOKEN_FILE, str(token), mode=0o600)

def read_journal() -> Dict[str, Any]:
    if not JOURNAL_FILE.exists():
        return {"state": "IDLE"}
    try:
        data = json.loads(JOURNAL_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or "state" not in data:
            raise ValueError("invalid_journal_shape")
        return data
    except Exception as exc:
        _quarantine_corrupt_file(JOURNAL_FILE, "journal_file")
        write_journal({"state": "CORRUPT_QUARANTINED"})
        raise CorruptStateError("corrupt_journal_file") from exc

def write_journal(data: Dict[str, Any]) -> None:
    atomic_write(JOURNAL_FILE, json.dumps(data), mode=0o600)

def _mark_manifest_state(batch_id: str, state: str) -> None:
    try:
        mpath = safe_batch_dir(batch_id) / "manifest.json"
        if mpath.exists():
            m = json.loads(mpath.read_text(encoding="utf-8"))
            m["state"] = state
            atomic_write(mpath, json.dumps(m), mode=0o600)
    except Exception as exc:
        audit_log({"event": "manifest_mark_failed", "batch_id": batch_id, "reason": type(exc).__name__})

def prune_old_batches(active_batch_id: str = "") -> None:
    if not BATCHES_DIR.exists():
        return
    prunable = []
    for d in BATCHES_DIR.iterdir():
        if not d.is_dir():
            continue
        mfile = d / "manifest.json"
        state = ""
        if mfile.exists():
            try:
                state = json.loads(mfile.read_text(encoding="utf-8")).get("state", "")
                if state == "CONFIRMED" and (d / "files").exists():
                    shutil.rmtree(d / "files", ignore_errors=True)
            except Exception:
                continue
        if d.name != active_batch_id and state != "ROLLED_BACK_FAILED":
            prunable.append(d)
    prunable.sort(key=lambda p: p.stat().st_mtime)
    while len(prunable) > MAX_RETAINED_BATCHES:
        shutil.rmtree(prunable.pop(0), ignore_errors=True)

def verify_canonical_request(batch_id: Any, actions: Any, token: Any, command: Any, dry_run: Any, exp: Any, mac: Any) -> bool:
    if not (
        isinstance(batch_id, str)
        and isinstance(token, int)
        and not isinstance(token, bool)
        and isinstance(command, str)
        and isinstance(dry_run, bool)
        and isinstance(exp, (int, float))
        and not isinstance(exp, bool)
        and isinstance(mac, str)
    ):
        return False
    if not (isinstance(actions, list) and all(isinstance(a, str) for a in actions)):
        return False
    exp_f = float(exp)
    now = time.time()
    if not math.isfinite(exp_f) or (now - CLOCK_SKEW_GRACE_SEC) > exp_f or exp_f > (now + MAX_REQUEST_TTL_SEC):
        return False
    if not HEX64_RE.fullmatch(mac):
        return False
    canon = json.dumps({"b": batch_id, "a": actions, "t": token, "c": command, "d": dry_run, "e": exp}, sort_keys=True, separators=(",", ":"))
    expected = hmac.new(get_hmac_key(), canon.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, mac)

def _affected_services(actions: List[HardeningAction]) -> List[str]:
    svcs: List[str] = []
    if any(a in actions for a in (HardeningAction.SSH_DISABLE_ROOT_LOGIN, HardeningAction.SSH_DISABLE_PASSWORD_AUTH)):
        svcs.append("ssh")
    if any(a in actions for a in (HardeningAction.NGINX_HIDE_VERSION, HardeningAction.NGINX_ADD_SECURITY_HEADERS, HardeningAction.NGINX_ENFORCE_TLS12)):
        svcs.append("nginx")
    if HardeningAction.REDIS_ENABLE_AUTH in actions:
        svcs.append("redis-server")
    return svcs

def snapshot_batch(batch_id: str, actions: List[HardeningAction]) -> Path:
    bdir = safe_batch_dir(batch_id)
    if (bdir / "manifest.json").exists():
        raise ValueError("duplicate_batch_id")
    files_dir = bdir / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(bdir, 0o700)
    os.chmod(files_dir, 0o700)
    manifest: Dict[str, Any] = {"state": "SNAPSHOTTED", "files": {}, "changed_services": _affected_services(actions)}

    for idx, fpath in enumerate(MANAGED_FILES):
        p = Path(fpath)
        if p.is_symlink():
            raise RuntimeError(f"symlink_rejected:{fpath}")
        if p.exists():
            st = p.stat()
            dest = files_dir / f"item_{idx}.bak"
            atomic_copy_secure(p, dest, final_mode=0o600, uid=0, gid=0)
            manifest["files"][fpath] = {"existed": True, "backup_name": dest.name, "mode": st.st_mode & 0o777, "uid": st.st_uid, "gid": st.st_gid}
        else:
            manifest["files"][fpath] = {"existed": False}

    res = _run(["iptables-save"])
    atomic_write(bdir / "iptables.rules", res.stdout, mode=0o600)
    atomic_write(bdir / "manifest.json", json.dumps(manifest), mode=0o600)
    return bdir

def restore_batch(batch_id: str, reload_services: bool = True) -> None:
    bdir = safe_batch_dir(batch_id)
    manifest_path = bdir / "manifest.json"
    if not manifest_path.exists():
        raise RollbackError("manifest_missing")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    restored: List[str] = []
    pending = list(manifest.get("files", {}).keys())
    try:
        for orig_path, meta in manifest.get("files", {}).items():
            dst = Path(orig_path)
            if dst.is_symlink():
                raise RollbackError(f"symlink_rejected_on_restore:{orig_path}")
            if meta.get("existed"):
                bak = bdir / "files" / meta["backup_name"]
                if not bak.exists():
                    raise RollbackError(f"backup_missing:{meta['backup_name']}")
                atomic_copy_secure(bak, dst, final_mode=int(meta.get("mode", 0o644)), uid=int(meta.get("uid", 0)), gid=int(meta.get("gid", 0)))
            elif dst.exists():
                dst.unlink()
                _fsync_dir(dst.parent)
            restored.append(orig_path)
            pending.remove(orig_path)

        rules_file = bdir / "iptables.rules"
        if not rules_file.exists():
            raise RollbackError("missing_iptables_snapshot")
        Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
        _run(["iptables-restore"], input_text=rules_file.read_text(encoding="utf-8"))
        _run(["sshd", "-t"])
        _run(["nginx", "-t"])
        if reload_services:
            for svc in manifest.get("changed_services", []):
                if svc == "nginx":
                    _run(["nginx", "-s", "reload"])
                else:
                    _run(["service", svc, "restart" if svc == "redis-server" else "reload"])
    except Exception as exc:
        raise RollbackError(f"partial_restore_failed:{type(exc).__name__}:restored={restored}:pending={pending}") from exc

def recover_on_startup() -> None:
    with locked():
        journal_corrupt = False
        tx_bid = ""
        try:
            tx = read_journal()
            st = tx.get("state", "")
            if st in ("ROLLED_BACK_FAILED", "CORRUPT_QUARANTINED"):
                emit_critical_alert("startup_blocked_by_terminal_error_state", str(tx.get("batch_id", "none")), st)
                sys.exit(1)
            if st in ("APPLYING", "PENDING_CONFIRM"):
                tx_bid = str(tx.get("batch_id", ""))
        except CorruptStateError:
            journal_corrupt = True

        target_bid = tx_bid
        if BATCHES_DIR.exists():
            snap_dirs = []
            for d in BATCHES_DIR.iterdir():
                mfile = d / "manifest.json"
                if d.is_dir() and mfile.exists():
                    try:
                        mst = json.loads(mfile.read_text(encoding="utf-8")).get("state", "")
                        if mst == "SNAPSHOTTED":
                            snap_dirs.append(d)
                    except Exception:
                        pass
            snap_dirs.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            if not target_bid and journal_corrupt and snap_dirs:
                target_bid = snap_dirs[0].name
            for orphan in snap_dirs:
                if orphan.name != target_bid:
                    _mark_manifest_state(orphan.name, "ABANDONED")

        if journal_corrupt and not target_bid:
            write_journal({"state": "IDLE"})
            emit_critical_alert("journal_reset_nothing_in_flight", "none", "journal_corrupt")
            return

        if target_bid:
            try:
                restore_batch(target_bid, reload_services=False)
                write_journal({"state": "ROLLED_BACK_ON_RECOVERY", "batch_id": target_bid})
                _mark_manifest_state(target_bid, "ROLLED_BACK_ON_RECOVERY")
                audit_log({"event": "startup_recovery_rollback", "batch_id": target_bid})
                prune_old_batches(active_batch_id=target_bid)
            except Exception as exc:
                reason = type(exc).__name__
                write_journal({"state": "ROLLED_BACK_FAILED", "batch_id": target_bid, "reason": reason})
                _mark_manifest_state(target_bid, "ROLLED_BACK_FAILED")
                emit_critical_alert("startup_recovery_failed", target_bid, reason)
                sys.exit(1)

def watchdog_tick() -> None:
    with locked():
        tx = read_journal()
        if tx.get("state") == "PENDING_CONFIRM" and time.time() >= float(tx.get("deadline", 0)):
            bid = str(tx.get("batch_id", ""))
            try:
                restore_batch(bid, reload_services=True)
                write_journal({"state": "ROLLED_BACK", "batch_id": bid})
                _mark_manifest_state(bid, "ROLLED_BACK")
                audit_log({"event": "watchdog_rollback", "batch_id": bid})
                prune_old_batches(active_batch_id=bid)
            except Exception as exc:
                reason = type(exc).__name__
                write_journal({"state": "ROLLED_BACK_FAILED", "batch_id": bid, "reason": reason})
                _mark_manifest_state(bid, "ROLLED_BACK_FAILED")
                emit_critical_alert("watchdog_rollback_failed", bid, reason)

def run_watchdog_daemon(poll_interval: float = 0.5) -> None:
    os.umask(0o077)
    audit_log({"event": "watchdog_daemon_started"})
    delay = poll_interval
    while True:
        try:
            watchdog_tick()
            delay = poll_interval
        except Exception as exc:
            emit_critical_alert("watchdog_loop_error", "none", type(exc).__name__)
            delay = min(delay * 2.0, 30.0)
        time.sleep(delay)

def _write_dropin(path: Path, directive_prefix: str, new_line: str) -> None:
    existing = path.read_text(encoding="utf-8") if path.exists() else ""
    lines = [ln for ln in existing.splitlines() if not ln.strip().lower().startswith(directive_prefix.lower())]
    lines.append(new_line)
    atomic_write(path, "\n".join(lines) + "\n", mode=0o644)

def _verify_redis_noauth_with_retry(retries: int = 20, sleep_sec: float = 0.5) -> None:
    rhost = os.environ.get("REDIS_HOST", "127.0.0.1")
    rport = int(os.environ.get("REDIS_PORT", "6379"))
    for _ in range(retries):
        try:
            with socket.create_connection((rhost, rport), timeout=1.0) as s:
                s.sendall(b"PING\r\n")
                if "NOAUTH" in s.recv(128).decode("utf-8", errors="replace").upper():
                    return
        except OSError:
            pass
        time.sleep(sleep_sec)
    raise RuntimeError("redis_auth_postcondition_failed")

def apply_and_verify_actions(actions: List[HardeningAction]) -> None:
    svcs: set[str] = set()
    fw_changed = False
    sshd_dropin = Path("/etc/ssh/sshd_config.d/00-secops.conf")
    nginx_dropin = Path("/etc/nginx/conf.d/00-secops.conf")

    for act in actions:
        if act == HardeningAction.SSH_DISABLE_ROOT_LOGIN:
            _write_dropin(sshd_dropin, "PermitRootLogin", "PermitRootLogin no")
            svcs.add("ssh")
        elif act == HardeningAction.SSH_DISABLE_PASSWORD_AUTH:
            _write_dropin(sshd_dropin, "PasswordAuthentication", "PasswordAuthentication no")
            svcs.add("ssh")
        elif act == HardeningAction.NGINX_HIDE_VERSION:
            main_cfg = Path("/etc/nginx/nginx.conf")
            txt = main_cfg.read_text(encoding="utf-8")
            if re.search(r"^\s*server_tokens\s+", txt, flags=re.M):
                txt = re.sub(r"^\s*server_tokens\s+[^;]+;", "    server_tokens off;", txt, flags=re.M)
            else:
                txt = txt.replace("http {", "http {\n    server_tokens off;", 1)
            atomic_write(main_cfg, txt, mode=0o644)
            svcs.add("nginx")
        elif act == HardeningAction.NGINX_ADD_SECURITY_HEADERS:
            for h, v in [
                ("add_header X-Frame-Options", '"DENY" always;'),
                ("add_header X-Content-Type-Options", '"nosniff" always;'),
                ("add_header Strict-Transport-Security", '"max-age=31536000" always;'),
                ("add_header Content-Security-Policy", '"default-src \'self\'" always;'),
            ]:
                _write_dropin(nginx_dropin, h, f"{h} {v}")
            svcs.add("nginx")
        elif act == HardeningAction.NGINX_ENFORCE_TLS12:
            main_cfg = Path("/etc/nginx/nginx.conf")
            txt = main_cfg.read_text(encoding="utf-8")
            updated, count = re.subn(r"^\s*ssl_protocols\s+[^;]+;", "        ssl_protocols TLSv1.2 TLSv1.3;", txt, flags=re.M)
            if count == 0:
                raise RuntimeError("nginx_no_active_ssl_protocols")
            updated = re.sub(r"^\s*ssl_ciphers\s+DEFAULT:@SECLEVEL=0;\s*\n?", "", updated, flags=re.M)
            atomic_write(main_cfg, updated, mode=0o644)
            svcs.add("nginx")
        elif act == HardeningAction.REDIS_ENABLE_AUTH:
            rpath = Path("/etc/redis/redis.conf")
            st = rpath.stat()
            lines = [ln for ln in rpath.read_text(encoding="utf-8").splitlines() if not re.match(r"^\s*requirepass\s+", ln)]
            pw = secrets.token_urlsafe(24)
            atomic_write(REDIS_SECRET_FILE, pw, mode=0o600)
            lines.append(f"requirepass {pw}")
            atomic_write(rpath, "\n".join(lines) + "\n", mode=0o640, uid=st.st_uid, gid=st.st_gid)
            svcs.add("redis-server")
        elif act == HardeningAction.REMOVE_EXPOSED_SECRETS:
            for sfile in ["/var/www/html/.env", "/var/www/html/.git/config"]:
                p = Path(sfile)
                if p.is_symlink():
                    raise RuntimeError(f"symlink_rejected:{sfile}")
                if p.exists():
                    p.unlink()
                    _fsync_dir(p.parent)
                if p.exists():
                    raise RuntimeError(f"secret_file_still_exists:{sfile}")
        elif act == HardeningAction.FW_DEFAULT_DENY_KEEP_SSH:
            _run(["iptables", "-I", "INPUT", "1", "-i", "lo", "-j", "ACCEPT"])
            _run(["iptables", "-I", "INPUT", "2", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
            _run(["iptables", "-I", "INPUT", "3", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"])
            _run(["iptables", "-I", "INPUT", "4", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "ACCEPT"])
            _run(["iptables", "-P", "INPUT", "DROP"])
            fw_changed = True

    if "ssh" in svcs:
        Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
        _run(["sshd", "-t"])
        eff = _run(["sshd", "-T"]).stdout.lower()
        if HardeningAction.SSH_DISABLE_ROOT_LOGIN in actions and "permitrootlogin no" not in eff:
            raise RuntimeError("ssh_root_postcondition_failed")
        if HardeningAction.SSH_DISABLE_PASSWORD_AUTH in actions and "passwordauthentication no" not in eff:
            raise RuntimeError("ssh_password_postcondition_failed")
        _run(["service", "ssh", "reload"])

    if "nginx" in svcs:
        _run(["nginx", "-t"])
        active = [ln.strip() for ln in _run(["nginx", "-T"]).stdout.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if HardeningAction.NGINX_HIDE_VERSION in actions and "server_tokens off;" not in active:
            raise RuntimeError("nginx_tokens_postcondition_failed")
        if HardeningAction.NGINX_ADD_SECURITY_HEADERS in actions:
            missing = [h for h in ("X-Frame-Options", "X-Content-Type-Options", "Strict-Transport-Security", "Content-Security-Policy") if not any(h in ln for ln in active)]
            if missing:
                raise RuntimeError(f"nginx_headers_postcondition_failed:{','.join(missing)}")
        if HardeningAction.NGINX_ENFORCE_TLS12 in actions and "ssl_protocols TLSv1.2 TLSv1.3;" not in active:
            raise RuntimeError("nginx_tls_postcondition_failed")
        _run(["nginx", "-s", "reload"])

    if "redis-server" in svcs:
        subprocess.run(["service", "redis-server", "stop"], check=False); subprocess.run(["pkill", "-x", "redis-server"], check=False); time.sleep(0.5); _run(["service", "redis-server", "start"])
        _verify_redis_noauth_with_retry()

    if fw_changed:
        rules = _run(["iptables", "-S", "INPUT"]).stdout
        if "-P INPUT DROP" not in rules or "-i lo -j ACCEPT" not in rules or "--dport 22 -j ACCEPT" not in rules or "80,443" not in rules:
            raise RuntimeError("iptables_postcondition_failed")

def handle_request(payload: Dict[str, Any], peer: Dict[str, int]) -> Dict[str, Any]:
    with locked():
        cmd = payload.get("command")
        token = payload.get("fencing_token")
        batch_id = payload.get("batch_id")
        raw_actions = payload.get("actions", [])
        dry_run = payload.get("dry_run", True)
        exp = payload.get("exp")
        mac = payload.get("mac")

        if not isinstance(cmd, str) or not isinstance(token, int) or isinstance(token, bool) or not isinstance(dry_run, bool):
            audit_log({**peer, "event": "rejected", "reason": "invalid_request_types"})
            return {"status": "rejected", "reason": "invalid_request_types"}

        auth_actions = [] if cmd == "CONFIRM" else raw_actions
        auth_dry = False if cmd == "CONFIRM" else dry_run
        if not verify_canonical_request(batch_id, auth_actions, token, cmd, auth_dry, exp, mac):
            audit_log({**peer, "event": "rejected", "cmd": cmd, "reason": "invalid_or_expired_hmac"})
            return {"status": "rejected", "reason": "invalid_or_expired_hmac"}

        try:
            safe_batch_dir(batch_id)
            last_tok = get_last_token()
        except (ValueError, CorruptStateError) as exc:
            audit_log({**peer, "event": "rejected", "reason": str(exc)})
            return {"status": "rejected", "reason": str(exc)}

        if token <= last_tok:
            audit_log({**peer, "event": "rejected", "cmd": cmd, "token": token, "reason": "stale_fencing_token"})
            return {"status": "rejected", "reason": "stale_fencing_token"}

        if cmd == "CONFIRM":
            save_token_atomic(token)
            try:
                tx = read_journal()
            except CorruptStateError as exc:
                return {"status": "rejected", "reason": str(exc)}
            if tx.get("batch_id") != batch_id or tx.get("state") != "PENDING_CONFIRM":
                return {"status": "failed", "reason": "rollback_already_triggered_or_invalid_batch"}
            if time.time() >= float(tx.get("deadline", 0)):
                try:
                    restore_batch(batch_id, reload_services=True)
                    write_journal({"state": "ROLLED_BACK", "batch_id": batch_id})
                    _mark_manifest_state(batch_id, "ROLLED_BACK")
                    prune_old_batches(active_batch_id=batch_id)
                    return {"status": "rejected", "reason": "deadline_expired_rolled_back"}
                except Exception as rb_exc:
                    write_journal({"state": "ROLLED_BACK_FAILED", "batch_id": batch_id, "reason": type(rb_exc).__name__})
                    _mark_manifest_state(batch_id, "ROLLED_BACK_FAILED")
                    emit_critical_alert("confirm_deadline_rollback_failed", batch_id, type(rb_exc).__name__)
                    return {"status": "rejected", "reason": "rollback_failed"}
            write_journal({"state": "CONFIRMED", "batch_id": batch_id})
            _mark_manifest_state(batch_id, "CONFIRMED")
            prune_old_batches(active_batch_id=batch_id)
            audit_log({**peer, "event": "batch_confirmed", "batch_id": batch_id, "token": token})
            return {"status": "confirmed", "batch_id": batch_id}

        if cmd == "APPLY":
            if not isinstance(raw_actions, list) or not raw_actions or not all(isinstance(x, str) for x in raw_actions):
                return {"status": "rejected", "reason": "invalid_actions_list"}
            try:
                actions = [HardeningAction(a) for a in raw_actions]
            except ValueError:
                return {"status": "rejected", "reason": "invalid_action"}
            act_strs = [a.value for a in actions]

            try:
                tx_state = read_journal().get("state")
            except CorruptStateError as exc:
                return {"status": "rejected", "reason": str(exc)}
            if tx_state in ("APPLYING", "PENDING_CONFIRM", "CORRUPT_QUARANTINED", "ROLLED_BACK_FAILED"):
                return {"status": "rejected", "reason": f"transaction_blocked:{tx_state}"}

            if dry_run:
                audit_log({**peer, "event": "dry_run_ok", "batch_id": batch_id, "actions": act_strs})
                return {"status": "dry_run_ok", "planned_actions": act_strs}

            save_token_atomic(token)
            try:
                snapshot_batch(batch_id, actions)
            except Exception as exc:
                return {"status": "aborted", "reason": f"snapshot_failed:{type(exc).__name__}"}

            write_journal({"state": "APPLYING", "batch_id": batch_id})
            try:
                apply_and_verify_actions(actions)
            except Exception as exc:
                try:
                    restore_batch(batch_id, reload_services=True)
                    write_journal({"state": "ROLLED_BACK_ON_ERROR", "batch_id": batch_id})
                    _mark_manifest_state(batch_id, "ROLLED_BACK_ON_ERROR")
                    prune_old_batches(active_batch_id=batch_id)
                except Exception as rb_exc:
                    write_journal({"state": "ROLLED_BACK_FAILED", "batch_id": batch_id, "reason": type(rb_exc).__name__})
                    _mark_manifest_state(batch_id, "ROLLED_BACK_FAILED")
                    emit_critical_alert("apply_error_rollback_failed", batch_id, type(rb_exc).__name__)
                    return {"status": "rolled_back_failed", "reason": type(rb_exc).__name__}
                return {"status": "rolled_back", "reason": type(exc).__name__}

            write_journal({"state": "PENDING_CONFIRM", "batch_id": batch_id, "deadline": time.time() + 180})
            audit_log({**peer, "event": "applied_pending_confirm", "batch_id": batch_id, "actions": act_strs})
            return {"status": "applied_pending_confirm", "batch_id": batch_id, "rollback_in_sec": 180}

        return {"status": "error", "reason": "unknown_command"}

def get_peer_credentials(conn: socket.socket) -> Dict[str, int]:
    if not hasattr(socket, "SO_PEERCRED"):
        if os.environ.get("SECOPS_TEST_ALLOW_NON_LINUX") == "1":
            return {"pid": 0, "uid": 1050, "gid": ALLOWED_CLIENT_GID}
        raise PermissionError("peercred_unsupported")
    pid, uid, gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    peer = {"pid": pid, "uid": uid, "gid": gid}
    if gid != ALLOWED_CLIENT_GID:
        audit_log({**peer, "event": "peer_gid_rejected"})
        raise PermissionError("peer_gid_not_allowed")
    return peer

def serve() -> None:
    os.umask(0o077)
    get_hmac_key()
    sock_path = Path(SOCKET_PATH)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.is_symlink():
        raise RuntimeError("refusing_symlink_socket")
    if sock_path.exists():
        sock_path.unlink()
    old_umask = os.umask(0o117)
    try:
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(SOCKET_PATH)
        os.chown(SOCKET_PATH, 0, ALLOWED_CLIENT_GID)
        srv.listen(8)
        srv.settimeout(1.0)
    finally:
        os.umask(old_umask)

    last_wd_err_ts = 0.0
    while True:
        try:
            watchdog_tick()
        except Exception as wd_exc:
            now_m = time.monotonic()
            if now_m - last_wd_err_ts >= 60.0:
                last_wd_err_ts = now_m
                emit_critical_alert("serve_loop_watchdog_error", "none", type(wd_exc).__name__)
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        with conn:
            peer = {"pid": -1, "uid": -1, "gid": -1}
            try:
                peer = get_peer_credentials(conn)
                buf = b""
                read_deadline = time.monotonic() + 5.0
                while b"\n" not in buf:
                    rem = read_deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("read_deadline")
                    conn.settimeout(rem)
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    if len(buf) > 8192:
                        raise ValueError("request_too_large")
                if b"\n" not in buf:
                    raise ValueError("missing_newline")
                conn.settimeout(120.0)
                resp = handle_request(json.loads(buf.split(b"\n", 1)[0].decode("utf-8")), peer)
            except Exception as exc:
                resp = {"status": "error", "reason": type(exc).__name__}
                audit_log({**peer, "event": "request_error", "reason": resp["reason"]})
            try:
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            except OSError:
                pass

if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) > 1 and sys.argv[1] == "--recover":
        recover_on_startup()
    elif len(sys.argv) > 1 and sys.argv[1] == "--watchdog":
        run_watchdog_daemon()
    elif len(sys.argv) > 1 and sys.argv[1] == "--watchdog-once":
        watchdog_tick()
    else:
        serve()
