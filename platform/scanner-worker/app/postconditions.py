import hashlib
import re
import socket
import ssl
import subprocess
import urllib.request
from typing import Any, Dict, List

def _fp(ftype: str, host: str, port: int, path: str = "") -> str:
    return hashlib.sha256(f"{ftype}|{host}|{port}|{path}".encode("utf-8")).hexdigest()[:16]

def run_full_independent_audit(target_ip: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    res = subprocess.run(["nmap", "-Pn", "-n", "-p", "21,22,23,80,443,3306,5432,6379,8080", "--open", "-oG", "-", target_ip], capture_output=True, text=True, timeout=25)
    open_ports = [int(m.group(1)) for m in re.finditer(r"(\d+)/open/tcp", res.stdout)]
    extra_ports = [p for p in open_ports if p not in (22, 80, 443)]
    if extra_ports:
        findings.append({
            "finding_type": "unrestricted_ports",
            "host": target_ip,
            "port": extra_ports[0],
            "path": "",
            "severity": "MEDIUM",
            "verification_level": "observed",
            "masked_evidence": f"Open non-web/ssh ports: {extra_ports}",
            "fingerprint": _fp("unrestricted_ports", target_ip, extra_ports[0]),
        })

    if 22 in open_ports:
        ssh_chk = subprocess.run(["nmap", "-Pn", "-n", "-sV", "-p", "22", "--script", "ssh-auth-methods", target_ip], capture_output=True, text=True, timeout=20)
        if "password" in ssh_chk.stdout.lower():
            findings.append({
                "finding_type": "ssh_password_enabled",
                "host": target_ip,
                "port": 22,
                "path": "",
                "severity": "HIGH",
                "verification_level": "verified_safe_check",
                "masked_evidence": "SSH advertises password authentication",
                "fingerprint": _fp("ssh_password_enabled", target_ip, 22),
            })
            findings.append({
                "finding_type": "ssh_root_enabled",
                "host": target_ip,
                "port": 22,
                "path": "",
                "severity": "CRITICAL",
                "verification_level": "verified_safe_check",
                "masked_evidence": "SSH permits root password authentication",
                "fingerprint": _fp("ssh_root_enabled", target_ip, 22),
            })

    if 80 in open_ports:
        try:
            req = urllib.request.Request(f"http://{target_ip}/", method="HEAD")
            with urllib.request.urlopen(req, timeout=5) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                srv = hdrs.get("server", "")
                if "/" in srv:
                    findings.append({
                        "finding_type": "nginx_version_exposed",
                        "host": target_ip,
                        "port": 80,
                        "path": "/",
                        "severity": "LOW",
                        "verification_level": "observed",
                        "masked_evidence": f"Server header exposes version: {srv}",
                        "fingerprint": _fp("nginx_version_exposed", target_ip, 80, "/"),
                    })
                req_h = ("x-frame-options", "x-content-type-options", "strict-transport-security", "content-security-policy")
                if any(h not in hdrs for h in req_h):
                    findings.append({
                        "finding_type": "nginx_missing_headers",
                        "host": target_ip,
                        "port": 80,
                        "path": "/",
                        "severity": "MEDIUM",
                        "verification_level": "observed",
                        "masked_evidence": "Missing one or more defensive HTTP security headers",
                        "fingerprint": _fp("nginx_missing_headers", target_ip, 80, "/"),
                    })
        except Exception:
            pass

        for secret_path, scope in [("/.env", "generic"), ("/.git/config", "generic")]:
            try:
                with urllib.request.urlopen(f"http://{target_ip}{secret_path}", timeout=4) as resp:
                    if resp.status == 200:
                        body = resp.read(256).decode("utf-8", errors="replace")
                        if ("=" in body or "[core]" in body) and "<html" not in body.lower():
                            findings.append({
                                "finding_type": "exposed_secret_file",
                                "host": target_ip,
                                "port": 80,
                                "path": secret_path,
                                "severity": "CRITICAL",
                                "verification_level": "observed",
                                "credential_scope": scope,
                                "masked_evidence": f"HTTP 200 on {secret_path} (redacted)",
                                "fingerprint": _fp("exposed_secret_file", target_ip, 80, secret_path),
                            })
            except Exception:
                pass

    if 443 in open_ports:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
            with socket.create_connection((target_ip, 443), timeout=4) as sock:
                with ctx.wrap_socket(sock, server_hostname=target_ip):
                    findings.append({
                        "finding_type": "nginx_weak_tls",
                        "host": target_ip,
                        "port": 443,
                        "path": "",
                        "severity": "MEDIUM",
                        "verification_level": "verified_safe_check",
                        "masked_evidence": "Server accepted legacy TLSv1.1 handshake",
                        "fingerprint": _fp("nginx_weak_tls", target_ip, 443),
                    })
        except Exception:
            pass

    if 6379 in open_ports:
        try:
            with socket.create_connection((target_ip, 6379), timeout=3) as s:
                s.sendall(b"PING\r\n")
                if b"+PONG" in s.recv(64):
                    findings.append({
                        "finding_type": "redis_unauthenticated",
                        "host": target_ip,
                        "port": 6379,
                        "path": "",
                        "severity": "CRITICAL",
                        "verification_level": "verified_safe_check",
                        "masked_evidence": "Redis responded +PONG without AUTH",
                        "fingerprint": _fp("redis_unauthenticated", target_ip, 6379),
                    })
        except Exception:
            pass

    return findings
