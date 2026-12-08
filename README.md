# Detection-as-Code Pipeline with CI Tests

Sigma detection rules, attack-stage unit test fixtures, a Python validation harness, and a GitHub Actions workflow across four intrusion stages.

## Intrusion Stages Covered

1. **Initial Access (`rules/01_initial_access_suspicious_user_agent.yml` — T1190):** Detects scanner/exploit tooling user-agents on web endpoints outside authorized scanner IPs.
2. **Execution (`rules/02_execution_encoded_powershell.yml` — T1059.001):** Detects PowerShell/pwsh invoked with encoded command flags.
3. **Persistence (`rules/03_persistence_cron_modification.yml` — T1053.003):** Detects cron entries referencing staging directories such as `/tmp/` or `/dev/shm/`.
4. **Exfiltration (`rules/04_exfiltration_large_outbound_curl.yml` — T1048):** Detects CLI transfer utilities handling archive or database dump files outside localhost.

## Running Tests Locally & in CI

```bash
python3 scripts/run_tests.py
```

GitHub Actions runs `.github/workflows/detection-ci.yml` automatically on pushes and pull requests to `main`.

## CI Failure Evidence

- Failure log: `evidence/ci-failure.log`
- Failed GitHub Actions screenshot: `evidence/github-actions-failed.png`
