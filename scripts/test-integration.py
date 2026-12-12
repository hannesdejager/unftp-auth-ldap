#!/usr/bin/env python3
"""Own an isolated LDAP fixture and clean it up even when a Cargo test fails."""
import os
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "unftp-auth-ldap-fixture:local"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


run("docker", "info", stdout=subprocess.DEVNULL)
run("curl", "--version", stdout=subprocess.DEVNULL)
run("docker", "build", "-t", IMAGE, str(ROOT / "tests/fixtures"))
container = output("docker", "run", "--detach", "--rm", "-p", "127.0.0.1::1389", "-p", "127.0.0.1::1636", IMAGE)
try:
    for attempt in range(100):
        ready = subprocess.run(
            ["docker", "exec", container, "ldapsearch", "-x", "-H", "ldap://127.0.0.1:1389", "-b", "dc=example,dc=org", "-s", "base"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if ready.returncode == 0:
            break
        time.sleep(0.1)
    else:
        run("docker", "logs", container)
        raise RuntimeError("LDAP fixture did not become ready")
    with tempfile.TemporaryDirectory(prefix="unftp-ldap-fixture-") as temp:
        ca = str(Path(temp) / "ca.pem")
        run("docker", "cp", f"{container}:/fixtures/certs/ca.pem", ca)
        env = os.environ.copy()
        env["LDAP_TEST_URL"] = "ldap://" + output("docker", "port", container, "1389/tcp")
        env["LDAP_TEST_LDAPS_URL"] = "ldaps://" + output("docker", "port", container, "1636/tcp")
        env["LDAP_TEST_CA"] = ca
        run("cargo", "test", "--locked", "--test", "directory", "--test", "ftp", "--", "--ignored", "--nocapture", cwd=ROOT, env=env)
        # Exercise the documented standalone lookup example against the same server.
        env.update(LDAP_URL=env["LDAP_TEST_URL"], LDAP_BASE_DN="ou=people,dc=example,dc=org",
                   LDAP_BIND_DN="cn=reader,dc=example,dc=org", LDAP_BIND_PASSWORD="fixture-reader-password",
                   LDAP_CA_FILE=ca, LDAP_USERNAME="alice", LDAP_PASSWORD="alice-password")
        run("cargo", "run", "--locked", "--example", "lookup", cwd=ROOT, env=env)
        env["FTP_ROOT"] = temp
        Path(temp, "hello.txt").write_text("example server bytes\n")
        run("cargo", "build", "--locked", "--example", "server", cwd=ROOT)
        server = subprocess.Popen([str(ROOT / "target/debug/examples/server")], cwd=ROOT, env=env,
                                  stdout=subprocess.PIPE, text=True)
        try:
            url = server.stdout.readline().strip()
            if not url.startswith("ftp://127.0.0.1:"):
                raise RuntimeError(f"example server did not report its listener: {url!r}")
            transferred = output("curl", "--silent", "--show-error", "--noproxy", "*", "--max-time", "15",
                                 "--ftp-port", "127.0.0.1", "--user", "alice:alice-password", url + "hello.txt")
            if transferred != "example server bytes":
                raise RuntimeError("example server returned unexpected bytes")
        finally:
            server.terminate()
            server.wait(timeout=5)
finally:
    run("docker", "rm", "--force", container, stdout=subprocess.DEVNULL)
