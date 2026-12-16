import os
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

MAX_LOG_BYTES = 2 * 1024 * 1024
SSH_FAIL_RE = re.compile(r"Failed password for .* from (\d+\.\d+\.\d+\.\d+)")
NGINX_RE = re.compile(r'^(\d+\.\d+\.\d+\.\d+) - - \[[^\]]+\] "[A-Z]+ ([^ ]+) [^"]+" (\d{3})')
SUSPICIOUS_PATH_RE = re.compile(r"(?i)(/\.env|/\.git|\.\./|union\+select|<script|etc/passwd)")

def _safe_read_lines(log_path: str) -> List[str]:
    p = Path(log_path)
    if not p.exists() or p.is_symlink() or not p.is_file():
        return []
    fd = os.open(str(p), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        raw = os.read(fd, MAX_LOG_BYTES).decode("utf-8", errors="replace")
    finally:
        os.close(fd)
    return raw.splitlines()

def analyze_logs(auth_log_path: str = "/shared/logs/auth.log", nginx_log_path: str = "/shared/logs/nginx_access.log") -> List[Dict[str, Any]]:
    anomalies: List[Dict[str, Any]] = []
    ssh_fails: Dict[str, int] = defaultdict(int)
    for line in _safe_read_lines(auth_log_path):
        m = SSH_FAIL_RE.search(line)
        if m:
            ssh_fails[m.group(1)] += 1

    for src_ip, count in sorted(ssh_fails.items()):
        if count >= 5:
            anomalies.append({
                "detection": "ssh_brute_force",
                "severity": "HIGH",
                "source_ip": src_ip,
                "event_count": count,
                "evidence": f"{count} failed SSH password attempts from {src_ip}",
            })

    web_probes: Dict[str, int] = defaultdict(int)
    web_404s: Dict[str, int] = defaultdict(int)
    for line in _safe_read_lines(nginx_log_path):
        m = NGINX_RE.search(line)
        if not m:
            continue
        src_ip, path, status = m.groups()
        if SUSPICIOUS_PATH_RE.search(path):
            web_probes[src_ip] += 1
        if status in ("403", "404"):
            web_404s[src_ip] += 1

    for src_ip, count in sorted(web_probes.items()):
        if count >= 3:
            anomalies.append({
                "detection": "web_secret_or_traversal_probing",
                "severity": "HIGH",
                "source_ip": src_ip,
                "event_count": count,
                "evidence": f"{count} probes targeting /.env, /.git, or traversal paths from {src_ip}",
            })

    for src_ip, count in sorted(web_404s.items()):
        if count >= 20:
            anomalies.append({
                "detection": "http_directory_sweep",
                "severity": "MEDIUM",
                "source_ip": src_ip,
                "event_count": count,
                "evidence": f"{count} 403/404 responses triggered by {src_ip}",
            })

    return anomalies
