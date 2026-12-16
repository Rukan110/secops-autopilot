# SecOps Autopilot — Validated Purple-Team Hardening Platform

An autonomous, deterministic **Find -> Validate -> Fix -> Re-Verify** security engineering platform built with strict privilege separation, cryptographic request authentication, and crash-safe rollback.

## Quickstart
```bash
export SECOPS_AGENT_HMAC_KEY=\$(python3 -c 'import secrets; print(secrets.token_hex(32))')
export ADMIN_API_TOKEN=\$(python3 -c 'import secrets; print(secrets.token_hex(24))')
export REMEDIATOR_INTERNAL_TOKEN=\$(python3 -c 'import secrets; print(secrets.token_hex(24))')

docker compose down -v && docker compose up -d --build
./scripts/verify_zones.sh
python3 scripts/eval_harness.py
```
