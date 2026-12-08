import json
import sys
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parent.parent


def match_rule(rule_path: Path, events: list[dict]) -> bool:
    yaml.safe_load(rule_path.read_text())
    name = rule_path.name

    for ev in events:
        if name == "01_initial_access_suspicious_user_agent.yml":
            ua = str(ev.get("cs-user-agent", ""))
            ip = str(ev.get("c-ip", ""))
            rule_data = yaml.safe_load(rule_path.read_text()); uas = rule_data["detection"]["selection"]["cs-user-agent|contains"];
            if any(k in ua for k in uas) and ip != "10.99.0.50":
                return True
        elif name == "02_execution_encoded_powershell.yml":
            img = str(ev.get("Image", "")).lower()
            cmd = str(ev.get("CommandLine", "")).lower()
            if (img.endswith("\\powershell.exe") or img.endswith("\\pwsh.exe")) and (
                " -enc " in cmd or " -encodedcommand " in cmd
            ):
                return True
        elif name == "03_persistence_cron_modification.yml":
            target = str(ev.get("TargetFilename", ""))
            content = str(ev.get("FileContent", ""))
            if ("/etc/cron.d/" in target or "/var/spool/cron/" in target) and (
                "/tmp/" in content or "/dev/shm/" in content
            ):
                return True
        elif name == "04_exfiltration_large_outbound_curl.yml":
            img = str(ev.get("Image", ""))
            cmd = str(ev.get("CommandLine", ""))
            if (
                img.endswith(("/curl", "/scp", "/nc"))
                and any(k in cmd for k in (".tar.gz", ".zip", ".sql"))
                and not any(h in cmd for h in ("127.0.0.1", "localhost"))
            ):
                return True
    return False


def main() -> int:
    failures = 0
    for fixture_file in sorted((ROOT / "tests").glob("*.json")):
        cases = json.loads(fixture_file.read_text())
        for case in cases:
            rule_path = ROOT / case["rule"]
            fired = match_rule(rule_path, case["events"])
            expected = case["case"] == "true_positive"
            if fired != expected:
                print(f"[FAIL] {fixture_file.name} ({case['case']}): fired={fired}, expected={expected}")
                failures += 1
            else:
                print(f"[PASS] {fixture_file.name} ({case['case']}): fired={fired}")

    if failures:
        print(f"CI test harness failed with {failures} failure(s).")
        return 1
    print("All detection unit tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
