#!/usr/bin/env python3
"""2faway - transparent 2FA for SSH logins that require an OIDC device-flow login.

Some HPC login nodes ask, after SSH-key auth, for an OIDC device-flow login in a
browser (an authentik server, username/password + TOTP). This tool does that
login headlessly so plain `ssh mycluster-nofa` (and scp, rsync, VS Code, ...)
keeps working.

How it is wired in (see README.md):
  * ssh_config `Match ... exec "twofaway.py ensure %n"` runs before every
    connection to the wrapped host. `ensure` checks whether a ControlMaster
    connection is alive and, if not, starts one in the background with
    SSH_ASKPASS pointing back to this script.
  * When sshd shows the "BROWSER LOGIN REQUIRED" prompt, ssh calls
    `twofaway.py askpass <prompt>`; the device URL is parsed from the prompt,
    the authentik flow is completed with username/password/TOTP from .env, and
    an empty answer ("[Enter]") is returned.
  * The real ssh command then multiplexes over the authenticated master.

Subcommands:
  ensure HOST      make sure an authenticated master for HOST exists
  askpass PROMPT   (called by ssh) answer the device-login prompt
  login URL        complete a device login for URL (debugging)
  totp             print the current TOTP code (debugging)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import struct
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urljoin, urlparse

HERE = Path(__file__).resolve().parent
ENV_CANDIDATES = [
    Path(os.environ["TWOFAWAY_ENV"]) if os.environ.get("TWOFAWAY_ENV") else None,
    HERE / ".env",
    Path.home() / ".config" / "2faway" / "env",
]
LOG = Path(os.environ.get("TWOFAWAY_LOG", Path.home() / ".cache" / "2faway" / "2faway.log"))
GUARD = "TWOFAWAY_INNER"
DEVICE_URL_RE = re.compile(r"https://\S+/device\?code=\S+")
DEBUG = bool(os.environ.get("TWOFAWAY_DEBUG"))


def log(msg: str) -> None:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} [{os.getpid()}] {msg}"
    with LOG.open("a") as fh:
        fh.write(line + "\n")
    if DEBUG:
        print(line, file=sys.stderr)


# --------------------------------------------------------------------------- #
# credentials
# --------------------------------------------------------------------------- #
def load_env() -> dict[str, str]:
    for path in ENV_CANDIDATES:
        if path and path.is_file():
            env = {}
            for raw in path.read_text().splitlines():
                raw = raw.strip()
                if not raw or raw.startswith("#") or "=" not in raw:
                    continue
                k, v = raw.split("=", 1)
                k = k.strip().removeprefix("export ").strip()
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                    v = v[1:-1]
                env[k] = v
            missing = [k for k in ("PASS", "TOTP_SEED") if not env.get(k)]
            if missing or not (env.get("USER") or env.get("USERMAIL")):
                sys.exit(f"2faway: {path} lacks {missing or 'USER/USERMAIL'}")
            return env
    sys.exit("2faway: no credentials file found (.env next to the script or ~/.config/2faway/env)")


def totp(seed: str, t: float | None = None, digits: int = 6, step: int = 30) -> str:
    """RFC 6238 TOTP (SHA1). Accepts a base32 seed or an otpauth:// URI."""
    if seed.startswith("otpauth://"):
        from urllib.parse import parse_qs
        q = parse_qs(urlparse(seed).query)
        seed = q["secret"][0]
        digits = int(q.get("digits", [digits])[0])
        step = int(q.get("period", [step])[0])
    key = seed.replace(" ", "").upper()
    key = base64.b32decode(key + "=" * (-len(key) % 8))
    counter = int((time.time() if t is None else t) // step)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 10**digits
    return str(code).zfill(digits)


# --------------------------------------------------------------------------- #
# authentik flow automation
# --------------------------------------------------------------------------- #
class LoginError(RuntimeError):
    pass


def device_login(device_url: str, env: dict[str, str], timeout: float = 20) -> None:
    import requests

    base = f"{urlparse(device_url).scheme}://{urlparse(device_url).netloc}"
    s = requests.Session()
    s.headers["User-Agent"] = "2faway/1.0"
    used_totp: set[str] = set()

    def executor_url(flow_page: str) -> str | None:
        """Map /if/flow/<slug>/?<q> to the executor API URL, else None."""
        p = urlparse(flow_page)
        m = re.match(r"^/if/flow/([^/]+)/?$", p.path)
        if not m:
            return None
        from urllib.parse import quote
        return f"{base}/api/v3/flows/executor/{m.group(1)}/?query={quote(p.query, safe='')}"

    url = device_url
    for _hop in range(15):
        r = s.get(url, timeout=timeout, allow_redirects=True)
        log(f"GET {urlparse(url).path} -> {r.status_code} {urlparse(r.url).path}")
        ex = executor_url(r.url)
        if ex is None:
            # Not a flow page: either we are done or something unexpected.
            if r.ok:
                log("reached non-flow page, assuming login complete")
                return
            raise LoginError(f"unexpected HTTP {r.status_code} at {r.url}")
        nxt = run_flow(s, ex, env, used_totp, timeout)
        if nxt is None:
            return
        url = urljoin(base, nxt)
    raise LoginError("too many redirects")


def run_flow(s, ex_url: str, env: dict[str, str], used_totp: set[str], timeout: float) -> str | None:
    """Drive one authentik flow via the executor API.

    Returns a URL to continue with (flow ended in a redirect) or None when the
    flow signalled completion without a redirect.
    """
    csrf = lambda: {"X-CSRFToken": s.cookies.get("authentik_csrf", ""), "Referer": ex_url}
    ch = s.get(ex_url, timeout=timeout, headers={"Accept": "application/json"}).json()
    for _step in range(20):
        comp = ch.get("component", "?")
        msgs = [m.get("message") for m in ch.get("flow_info", {}).get("messages", [])]
        errs = ch.get("response_errors") or {}
        log(f"stage {comp}" + (f" messages={msgs}" if msgs else "") + (f" errors={errs}" if errs else ""))

        if comp == "xak-flow-redirect":
            return ch["to"]
        if comp in ("ak-stage-access-denied", "ak-stage-flow-error"):
            raise LoginError(f"{comp}: {ch.get('error_message') or ch.get('error') or msgs}")
        if errs and comp in ("ak-stage-identification", "ak-stage-password"):
            raise LoginError(f"credentials rejected: {errs}")

        if comp == "ak-stage-identification":
            uid = env.get("USER") or env.get("USERMAIL")
            body = {"component": comp, "uid_field": uid}
            if ch.get("password_fields"):
                body["password"] = env["PASS"]
        elif comp == "ak-stage-password":
            body = {"component": comp, "password": env["PASS"]}
        elif comp == "ak-stage-authenticator-validate":
            dcs = ch.get("device_challenges") or []
            totp_dc = next((d for d in dcs if d.get("device_class") == "totp"), None)
            if dcs and totp_dc is None:
                raise LoginError(f"no TOTP device offered: {[d.get('device_class') for d in dcs]}")
            selected = ch.get("selected_challenge")
            if totp_dc and len(dcs) > 1 and (not selected or selected.get("device_class") != "totp"):
                body = {"component": comp, "selected_challenge": totp_dc}
            else:
                if errs:
                    raise LoginError(f"TOTP rejected: {errs}")
                code = totp(env["TOTP_SEED"])
                if code in used_totp:  # authentik refuses re-use of a code
                    wait = 30 - time.time() % 30 + 1
                    log(f"waiting {wait:.0f}s for a fresh TOTP code")
                    time.sleep(wait)
                    code = totp(env["TOTP_SEED"])
                used_totp.add(code)
                body = {"component": comp, "code": code}
        elif comp == "ak-stage-consent":
            body = {"component": comp, "token": ch.get("token")}
        elif comp == "ak-stage-user-login":
            body = {"component": comp, "remember_me": False}
        elif comp == "ak-stage-autosubmit":
            r = s.post(ch["url"], data=ch.get("attrs", {}), timeout=timeout)
            return r.url
        elif comp in ("ak-provider-oauth2-device-code-finish", "ak-stage-device-code-finish"):
            log("device code accepted")
            return None
        elif comp == "ak-provider-oauth2-device-code":
            raise LoginError("authentik asks for the device code again: code invalid or expired")
        else:
            raise LoginError(f"unhandled stage {comp!r}; run with TWOFAWAY_DEBUG=1")

        r = s.post(ex_url, json=body, timeout=timeout,
                   headers={"Accept": "application/json", **csrf()})
        if r.status_code not in (200, 302):
            raise LoginError(f"executor HTTP {r.status_code} on {comp}")
        if r.status_code == 302 or not r.headers.get("content-type", "").startswith("application/json"):
            ch = s.get(ex_url, timeout=timeout, headers={"Accept": "application/json"}).json()
        else:
            ch = r.json()
    raise LoginError("flow did not finish")


# --------------------------------------------------------------------------- #
# ssh glue
# --------------------------------------------------------------------------- #
def cmd_askpass(prompt: str) -> int:
    m = DEVICE_URL_RE.search(prompt)
    first = prompt.strip().splitlines()[0] if prompt.strip() else ""
    if not m:
        if "BROWSER LOGIN" in prompt or "[Enter]" in prompt:
            print("")
            return 0
        # Host-key questions, passphrases, ...: not ours. Refuse rather than guess.
        log(f"askpass: refusing unknown prompt {first!r}")
        return 1
    url = m.group(0)
    log(f"askpass: device login for {urlparse(url).netloc}")
    try:
        device_login(url, load_env())
    except Exception as e:  # noqa: BLE001
        log(f"askpass: login FAILED: {e}")
        print(f"2faway: device login failed: {e} (log: {LOG})", file=sys.stderr)
        return 1
    log("askpass: login OK")
    print("")
    return 0


def askpass_shim() -> Path:
    """SSH_ASKPASS takes no arguments, so pin this interpreter in a tiny shim."""
    shim = LOG.parent / "askpass.sh"
    text = f'#!/bin/sh\nexec "{sys.executable}" "{Path(__file__).resolve()}" askpass "$@"\n'
    if not shim.is_file() or shim.read_text() != text:
        shim.parent.mkdir(parents=True, exist_ok=True)
        shim.write_text(text)
        shim.chmod(0o700)
    return shim


def master_alive(host: str, env: dict) -> bool:
    r = subprocess.run(["ssh", "-O", "check", host], env=env,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return r.returncode == 0


def cmd_ensure(host: str) -> int:
    """Start an authenticated ControlMaster for HOST if none is running.

    Called from ssh_config `Match exec`, so it must never print to stdout and
    must not recurse (guarded by $TWOFAWAY_INNER).
    """
    if os.environ.get(GUARD):
        return 0
    env = dict(os.environ, **{GUARD: "1"})
    if master_alive(host, env):
        return 0

    import fcntl
    lock_path = LOG.parent / f"ensure-{re.sub(r'[^A-Za-z0-9_.-]', '_', host)}.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)  # serialise parallel connections (e.g. VS Code)
        if master_alive(host, env):
            return 0
        log(f"ensure: starting master for {host}")
        env.update(SSH_ASKPASS=str(askpass_shim()),
                   SSH_ASKPASS_REQUIRE="force",
                   TWOFAWAY_ASKPASS="1")
        env.setdefault("DISPLAY", ":0")
        r = subprocess.run(
            ["ssh", "-f", "-N", "-o", "ControlMaster=yes", host],
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            timeout=120, start_new_session=True,
        )
        if r.returncode != 0:
            err = r.stderr.decode(errors="replace").strip()
            log(f"ensure: master for {host} failed rc={r.returncode}: {err[-500:]}")
            print(f"2faway: could not authenticate to {host}: {err.splitlines()[-1] if err else r.returncode}",
                  file=sys.stderr)
            return 0  # let the real ssh continue and show its own error
        log(f"ensure: master for {host} up")
    return 0


def main(argv: list[str]) -> int:
    # ssh invokes SSH_ASKPASS with the prompt as the only argument.
    if os.environ.get("TWOFAWAY_ASKPASS") and (len(argv) < 2 or argv[1] not in ("ensure", "login", "totp", "askpass")):
        return cmd_askpass(" ".join(argv[1:]))
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, args = argv[1], argv[2:]
    if cmd == "askpass":
        return cmd_askpass(" ".join(args))
    if cmd == "ensure" and args:
        return cmd_ensure(args[0])
    if cmd == "login" and args:
        device_login(args[0], load_env())
        print("login OK")
        return 0
    if cmd == "totp":
        print(totp(load_env()["TOTP_SEED"]))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
