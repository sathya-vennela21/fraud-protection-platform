"""Exercise a disposable Android emulator, protected PostgreSQL, and a real browser.

Requires a booted emulator, assembled debug/test APKs and built dashboard.
No real accounts, real reports, permissions outside the demo or external requests.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen
from uuid import uuid4

import psycopg

ROOT = Path(__file__).resolve().parents[2]
API = "http://127.0.0.1:8000/api/v1/demo"
UI = "http://127.0.0.1:4173"
APP = "com.fraudprotection.demo"


def request(url, token="", method="GET"):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    with urlopen(Request(url, headers=headers, method=method), timeout=6) as response:
        return json.load(response)


def ready(url, process):
    for _ in range(60):
        if process.poll() is not None:
            raise RuntimeError("Local service exited before readiness")
        try:
            return request(url)
        except (OSError, ValueError):
            time.sleep(1)
    raise RuntimeError("Local service did not become ready")


def adb(*args):
    return subprocess.run(["adb", *args], check=True, timeout=120)


def instrument(method, workspace, token):
    try:
        result = subprocess.run(
            ["adb", "shell", "am", "instrument", "-w", "-r", "-e", "class",
             f"{APP}.EmulatorAcceptanceTest#{method}", "-e", "workspace_id", workspace,
             "-e", "access_token", token, f"{APP}.test/androidx.test.runner.AndroidJUnitRunner"],
            capture_output=True, text=True, timeout=360,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Instrumentation timed out: {method}") from None
    output = (result.stdout + "\n" + result.stderr).replace(token, "[redacted]")
    print(output, flush=True)
    assert result.returncode == 0 and "OK (1 test)" in output and "FAILURES!!!" not in output, method


def main():
    serial = os.environ.get("ANDROID_SERIAL", "")
    assert serial.startswith("emulator-"), "Use only a disposable emulator"
    adb("get-state")
    with psycopg.connect(os.environ["CI_POSTGRES_ADMIN_DSN"], autocommit=True) as conn:
        for relative in ("database/migrations/001_uem_v1.sql",
                         "database/migrations/002_integrated_workspace.sql",
                         "database/migrations/003_threatguard_alerts.sql",
                         "database/migrations/004_workspace_privacy.sql",
                         "database/tests/protected_role.sql"):
            conn.execute((ROOT / relative).read_text())

    token = secrets.token_urlsafe(32)
    print("::add-mask::" + token, flush=True)
    with tempfile.TemporaryDirectory(prefix="fraud-emulator-") as tmp:
        temp = Path(tmp)
        digests = temp / "token-digests.json"
        digests.write_text(json.dumps({hashlib.sha256(token.encode()).hexdigest(): str(uuid4())}))
        digests.chmod(0o600)
        env = dict(os.environ, FRAUD_MODE="protected",
                   FRAUD_DATABASE_URL=os.environ["CI_POSTGRES_RUNTIME_DSN"], FRAUD_TOKEN_FILE=str(digests))
        processes = []
        try:
            with (temp / "backend.log").open("w") as backend_log, (temp / "preview.log").open("w") as preview_log:
                backend = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app",
                                            "--host", "127.0.0.1", "--port", "8000"],
                                           cwd=ROOT / "backend", env=env, stdout=backend_log, stderr=subprocess.STDOUT)
                processes.append(backend)
                preview = subprocess.Popen([str(ROOT / "dashboard/node_modules/.bin/vite"), "preview",
                                            "--host", "127.0.0.1", "--port", "4173", "--strictPort"],
                                           cwd=ROOT / "dashboard", stdout=preview_log, stderr=subprocess.STDOUT)
                processes.append(preview)
                assert ready(API + "/config", backend)["mode"] == "protected"
                assert ready(UI + "/api/v1/demo/config", preview)["persistence"] == "postgresql"
                workspace = request(API + "/workspaces", token, "POST")["workspace_id"]
                base = API + "/workspaces/" + workspace
                apk = ROOT / "android/app/build/outputs/apk"
                adb("install", "-r", str(apk / "debug/app-debug.apk"))
                adb("install", "-r", "-t", str(apk / "androidTest/debug/app-debug-androidTest.apk"))
                adb("shell", "pm", "clear", APP)
                adb("reverse", "tcp:8000", "tcp:8000")
                instrument("deviceReportsAndNotificationPermission", workspace, token)
                snapshot = request(base, token)
                assert len(snapshot["events"]) == 6
                assert {e["event_type"] for e in snapshot["events"]} == {"call", "web", "sms", "email", "notification", "transaction"}
                assert len(snapshot["incidents"]) == 1
                assert len(snapshot["assessment"]["candidate_links"]) == 7
                transaction = next(e for e in snapshot["events"] if e["event_type"] == "transaction")
                assert transaction["event_id"] in snapshot["assessment"]["unlinked_event_ids"]
                assert any(a["code"] == "reported_disclosure" and a["acknowledged_at"]
                           for a in request(base + "/alerts", token)["alerts"])
                print("Android submission and acknowledgement persisted in PostgreSQL; six reports, seven edges, one candidate.", flush=True)
                subprocess.run([sys.executable, "tests/connected_smoke.py"], cwd=ROOT / "dashboard",
                               env=dict(os.environ, DEMO_ACCESS_TOKEN=token, DASHBOARD_URL=UI,
                                        ANDROID_WORKSPACE_ID=workspace), check=True, timeout=180)
                instrument("dashboardEscalationReceived", workspace, token)
                result = request(base, token)
                assert len(result["events"]) == 6 and result["incidents"][0]["status"] == "closed"
                assert any(a["code"] == "assistance_payment" and a["acknowledged_at"]
                           for a in request(base + "/alerts", token)["alerts"])
                print("Full emulator → protected backend → dashboard investigation/recovery → emulator alert acceptance passed.", flush=True)
        except Exception:
            for name in ("backend.log", "preview.log"):
                if (temp / name).exists():
                    print((temp / name).read_text()[-6000:].replace(token, "[redacted]"), flush=True)
            raise
        finally:
            for process in reversed(processes):
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            subprocess.run(["adb", "reverse", "--remove", "tcp:8000"], timeout=10, check=False)


if __name__ == "__main__":
    main()
