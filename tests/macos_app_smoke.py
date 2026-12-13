"""Launch the extracted .app through LaunchServices and stop its actual receiver."""
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request


def run(app):
    app = Path(app).resolve()
    version = plistlib.loads((app / "Contents/Info.plist").read_bytes())["CFBundleShortVersionString"]
    with tempfile.TemporaryDirectory(prefix="fastikdrop-app-") as temp:
        root = Path(temp)
        settings = root / "settings"
        handoff = settings / "dashboard.json"
        subprocess.run(["/usr/bin/open", "-n", str(app), "--args", "--no-browser",
                        "--bind", "127.0.0.1", "--port", "0", "--help-port", "0", "--admin-port", "0",
                        "--dir", str(root / "received"), "--data-dir", str(settings)], check=True, timeout=15)
        deadline = time.monotonic() + 30
        while not handoff.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        assert handoff.exists(), "Finder launch did not start the receiver"
        assert handoff.stat().st_mode & 0o777 == 0o600, "desktop capability file is not private"
        address = urllib.parse.urlsplit(json.loads(handoff.read_text())["url"])
        assert address.scheme == "http" and address.hostname == "127.0.0.1"
        token = urllib.parse.parse_qs(address.fragment)["admin"][0]
        origin = f"http://{address.netloc}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def call(path, data=None):
            request = urllib.request.Request(origin + path, data=data,
                headers={"Authorization": "Bearer " + token, "Origin": origin, "Content-Type": "application/json"})
            with opener.open(request, timeout=10) as response:
                return json.load(response)

        try:
            state = call("/api/admin/state")
            assert state["version"] == version, "app and receiver versions differ"
            assert Path(state["saveDir"]).samefile(root / "received")
        finally:
            call("/api/admin/stop", b"{}")
        deadline = time.monotonic() + 20
        while handoff.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not handoff.exists(), "receiver did not stop cleanly"
        print(json.dumps({"macos_app_launch": True, "authenticated_dashboard": True,
                          "clean_shutdown": True, "version": version}))


if __name__ == "__main__":
    if sys.platform != "darwin":
        raise SystemExit("This smoke test requires native macOS")
    run(sys.argv[1])
