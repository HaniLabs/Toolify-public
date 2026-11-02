#!/usr/bin/env python3
"""Verify the local password fixture, not Cua approval or password delivery."""
import datetime
import http.cookiejar
import json
import os
import pathlib
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]


def main():
    os.umask(0o077)
    checks = {}
    with tempfile.TemporaryDirectory(prefix="keyvault-fixture-", dir=ROOT / "work") as folder:
        home = pathlib.Path(folder)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        config = {"username": "fixture-alice", "password": secrets.token_urlsafe(32), "port": port}
        path = home / "fixture.json"
        path.write_text(json.dumps(config))
        jar = http.cookiejar.CookieJar()
        browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        anonymous = urllib.request.build_opener()

        def request(route, data=None, authenticated=False):
            encoded = None if data is None else urllib.parse.urlencode(data).encode()
            try:
                with (browser if authenticated else anonymous).open(origin + route, encoded, timeout=3) as response:
                    return response.status, response.read(), response.geturl()
            except urllib.error.HTTPError as error:
                return error.code, error.read(), error.geturl()

        with (home / "server.log").open("w") as log:
            process = subprocess.Popen([sys.executable, str(ROOT / "examples/keyvaultcatalog/server.py"), "--config", str(path)], stdout=log, stderr=log)
            try:
                for _ in range(100):
                    if process.poll() is not None:
                        raise RuntimeError("Fixture exited during startup")
                    try:
                        if request("/fixture/status")[0] == 200:
                            break
                    except (OSError, urllib.error.URLError):
                        time.sleep(.05)
                else:
                    raise RuntimeError("Fixture did not become ready")
                checks["private_config"] = path.stat().st_mode & 0o777 == 0o600
                checks["provisioning_disabled_by_default"] = request("/provision")[0] == 404
                checks["anonymous_identity_and_catalog_denied"] = all(request(route)[0] == 401 for route in ("/api/whoami", "/private/catalog?q=blue"))
                checks["anonymous_page_redirects_to_login"] = request("/private")[2] == origin + "/login"
                checks["login_page_has_no_prefilled_password"] = config["password"].encode() not in request("/login")[1]
                (home / "provision.enabled").touch(mode=0o600)
                status, page, _ = request("/provision")
                checks["explicit_seed_form"] = status == 200 and b'type="password"' in page and config["password"].encode() in page
                (home / "provision.enabled").unlink()
                checks["seed_form_revoked_without_restart"] = request("/provision")[0] == 404
                for username, password in ((config["username"], "incorrect"), ("wrong-account", config["password"])):
                    assert request("/login", {"username": username, "password": password}, True)[0] == 401
                checks["wrong_password_and_account_denied"] = not list(jar)
                status, page, final_url = request("/login", {"username": config["username"], "password": config["password"]}, True)
                checks["password_login_reaches_visible_account"] = status == 200 and final_url == origin + "/private" and b"Signed in as fixture-alice" in page
                checks["independent_identity_endpoint"] = json.loads(request("/api/whoami", authenticated=True)[1]) == {"identity": "fixture-alice"}
                for query in ("blue", "notebook", "absent"):
                    result = json.loads(request("/private/catalog?q=" + query, authenticated=True)[1])
                    assert result["query"] == query and result["total_stock"] == sum(item["stock"] for item in result["items"])
                    assert all(query.casefold() in item["name"].casefold() for item in result["items"])
                    if query == "absent":
                        assert result["items"] == []
                checks["changed_catalog_inputs"] = True
                cookies = list(jar)
                checks["bounded_httponly_cookie"] = len(cookies) == 1 and cookies[0].name == "fixture_session" and cookies[0].expires is not None and cookies[0].has_nonstandard_attr("HttpOnly")
                checks["second_client_remains_anonymous"] = request("/api/whoami")[0] == 401
                assert request("/fixture/expire", {})[0] == 204
                checks["server_expiry_invalidates_retained_cookie"] = request("/api/whoami", authenticated=True)[0] == 401
                checks["attempt_counts"] = json.loads(request("/fixture/status")[1]) == {"attempted": 3, "successful": 1}
            finally:
                process.terminate()
                process.wait(timeout=10)
        checks["no_credential_in_server_log"] = config["password"] not in (home / "server.log").read_text()
    report = {"status": "passed" if all(checks.values()) else "failed", "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "scope": "Controlled loopback fixture HTTP behavior only. No Cua, Chrome, Keyvault import, biometric approval, unattended rule, or Go handoff is established by this test.", "checks": checks}
    (ROOT / "outputs/keyvault-fixture-checks.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "checks": len(checks)}))
    assert report["status"] == "passed"


if __name__ == "__main__":
    main()
