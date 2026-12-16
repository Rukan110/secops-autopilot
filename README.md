# SecOps Autopilot

A validated purple-team platform that finds, verifies, fixes, and re-tests host security configurations using isolated networks, HMAC-signed requests, and automatic rollback.

## Run the Demo
- Export strong random values for `SECOPS_AGENT_HMAC_KEY`, `ADMIN_API_TOKEN`, and `REMEDIATOR_INTERNAL_TOKEN`.
- Start all services with `docker compose down -v && docker compose up -d --build`.
- Verify network isolation using `./scripts/verify_zones.sh`.
- Execute the end-to-end check via `python3 run_e2e_test.py`.
