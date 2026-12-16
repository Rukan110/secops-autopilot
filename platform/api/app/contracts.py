import hashlib
from enum import Enum
from typing import Dict, List, Optional
from pydantic import BaseModel

class FindingType(str, Enum):
    SSH_ROOT_ENABLED = "ssh_root_enabled"
    SSH_PASSWORD_ENABLED = "ssh_password_enabled"
    REDIS_UNAUTHENTICATED = "redis_unauthenticated"
    EXPOSED_SECRET_FILE = "exposed_secret_file"
    EXPOSED_JS_SECRET = "exposed_js_secret"
    NGINX_VERSION_EXPOSED = "nginx_version_exposed"
    NGINX_MISSING_HEADERS = "nginx_missing_headers"
    NGINX_WEAK_TLS = "nginx_weak_tls"
    UNRESTRICTED_PORTS = "unrestricted_ports"

class HardeningAction(str, Enum):
    SSH_DISABLE_ROOT_LOGIN = "ssh.disable_root_login"
    SSH_DISABLE_PASSWORD_AUTH = "ssh.disable_password_auth"
    NGINX_HIDE_VERSION = "nginx.server_tokens_off"
    NGINX_ADD_SECURITY_HEADERS = "nginx.add_security_headers"
    NGINX_ENFORCE_TLS12 = "nginx.enforce_tls12"
    REDIS_ENABLE_AUTH = "redis.enable_auth"
    REMOVE_EXPOSED_SECRETS = "web.remove_exposed_secrets"
    FW_DEFAULT_DENY_KEEP_SSH = "fw.default_deny_keep_ssh"

class Finding(BaseModel):
    finding_type: FindingType
    host: str
    port: int
    path: str = ""
    severity: str
    verification_level: str
    masked_evidence: str
    credential_scope: Optional[str] = None
    fingerprint: Optional[str] = None

    def model_post_init(self, __context) -> None:
        if not self.fingerprint:
            raw = f"{self.finding_type.value}|{self.host}|{self.port}|{self.path}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

WEIGHTS: Dict[FindingType, int] = {
    FindingType.SSH_ROOT_ENABLED: 20,
    FindingType.SSH_PASSWORD_ENABLED: 15,
    FindingType.REDIS_UNAUTHENTICATED: 20,
    FindingType.EXPOSED_SECRET_FILE: 20,
    FindingType.NGINX_VERSION_EXPOSED: 5,
    FindingType.NGINX_MISSING_HEADERS: 5,
    FindingType.NGINX_WEAK_TLS: 10,
    FindingType.UNRESTRICTED_PORTS: 5,
}

ACTION_MAP: Dict[FindingType, HardeningAction] = {
    FindingType.SSH_ROOT_ENABLED: HardeningAction.SSH_DISABLE_ROOT_LOGIN,
    FindingType.SSH_PASSWORD_ENABLED: HardeningAction.SSH_DISABLE_PASSWORD_AUTH,
    FindingType.REDIS_UNAUTHENTICATED: HardeningAction.REDIS_ENABLE_AUTH,
    FindingType.EXPOSED_SECRET_FILE: HardeningAction.REMOVE_EXPOSED_SECRETS,
    FindingType.NGINX_VERSION_EXPOSED: HardeningAction.NGINX_HIDE_VERSION,
    FindingType.NGINX_MISSING_HEADERS: HardeningAction.NGINX_ADD_SECURITY_HEADERS,
    FindingType.NGINX_WEAK_TLS: HardeningAction.NGINX_ENFORCE_TLS12,
    FindingType.UNRESTRICTED_PORTS: HardeningAction.FW_DEFAULT_DENY_KEEP_SSH,
}

def compute_hardening_score(findings: List[Finding]) -> int:
    verified_types = {
        f.finding_type for f in findings
        if f.verification_level in ("observed", "verified_safe_check")
        and f.finding_type != FindingType.EXPOSED_JS_SECRET
    }
    penalty = sum(WEIGHTS.get(ft, 0) for ft in verified_types)
    return max(0, 100 - penalty)

def select_remediation_actions(findings: List[Finding]) -> List[HardeningAction]:
    ordered: List[HardeningAction] = []
    for f in findings:
        if f.verification_level in ("observed", "verified_safe_check") and f.finding_type in ACTION_MAP:
            act = ACTION_MAP[f.finding_type]
            if act not in ordered:
                ordered.append(act)
    return ordered
