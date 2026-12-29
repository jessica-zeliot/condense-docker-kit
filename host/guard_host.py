#!/usr/bin/env python3
"""Runs on the laptop or CI runner, outside the sandbox. Python standard library only.

  guard_host.py open --sandbox NAME --workload W [--machine M] [--owner O]
      Open a job in Condense. Do this before creating the sandbox.

  guard_host.py run --sandbox NAME -- COMMAND...
      Wait for the kit to report, run COMMAND, forward Docker's network log,
      and stop everything as soon as Condense says "fail".

Exit codes of run: 0 pass or warn, 1 fail, 2 no trustworthy answer (treated
as a failed check), otherwise the exit code of COMMAND.

Needs CONDENSE_URL (the intake app's full https address) and
CONDENSE_HOST_TOKEN in the environment.
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid

SBX = os.getenv("SBX", "sbx")


def say(text):
    print(f"[condense] {text}", file=sys.stderr, flush=True)


class Condense:
    def __init__(self):
        self.url = os.environ["CONDENSE_URL"].rstrip("/")
        self.token = os.environ["CONDENSE_HOST_TOKEN"]

    def call(self, path, body=None):
        req = urllib.request.Request(self.url + path, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)

    def send(self, kind, sandbox, data=None, labels=None):
        self.call("/ingest", {"kind": kind, "sandbox": sandbox, "ts": int(time.time() * 1000),
                              "data": data or {}, "labels": labels or {}})

    def verdict(self, sandbox):
        try:
            return self.call(f"/verdict/{sandbox}")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise


def pick(entry, *names):
    low = {k.lower().replace("_", ""): v for k, v in entry.items()}
    return next((low[n] for n in names if low.get(n) not in (None, "")), None)


def parse_policy_log(doc):
    """Yield (host, decision, count) from `sbx policy log --json`.

    Docker documents the columns but not the JSON field names, so this accepts
    a flat list with a decision field, or lists grouped as allowed and blocked.
    """
    def walk(node, group):
        if isinstance(node, list):
            for x in node:
                yield from walk(x, group)
        elif isinstance(node, dict):
            host = pick(node, "host", "resource", "domain", "url")
            if isinstance(host, str):
                word = str(pick(node, "decision", "action", "outcome", "status") or group or "").lower()
                decision = "block" if any(w in word for w in ("block", "deny", "denied")) else "allow" if "allow" in word else None
                if decision:
                    count = pick(node, "count", "countsince")
                    yield host, decision, int(count) if str(count).isdigit() else 1
                return
            for k, v in node.items():
                yield from walk(v, k if any(w in k.lower() for w in ("allow", "block", "den")) else group)
    yield from walk(doc, None)


class PolicyLog:
    """Turns Docker's running totals into events, one per increase."""

    def __init__(self, api, sandbox):
        self.api, self.sandbox = api, sandbox
        self.totals, self.lock, self.ok = {}, threading.Lock(), False

    def poll(self, baseline=False):
        with self.lock:
            p = subprocess.run([SBX, "policy", "log", self.sandbox, "--json"], capture_output=True, text=True, timeout=20)
            if p.returncode:
                raise RuntimeError(p.stderr.strip()[:200] or f"sbx policy log exited {p.returncode}")
            now = {}
            for host, decision, count in parse_policy_log(json.loads(p.stdout or "[]")):
                now[host, decision] = now.get((host, decision), 0) + count
            for (host, decision), count in now.items():
                new = count - self.totals.get((host, decision), 0)
                if new > 0 and not baseline:
                    self.api.send("net", self.sandbox, {"host": host, "decision": decision, "count": new})
                self.totals[host, decision] = count
            self.ok = True

    def loop(self, stop):
        while not stop.wait(1.0):
            try:
                self.poll()
            except Exception as e:  # noqa: BLE001
                self.ok = False
                say(f"network log: {e}")


def report(v, seconds=None):
    lines = [f"Verdict: {v['verdict'].upper()}   rules: {', '.join(v['rules'])}"]
    for f in v["findings"]:
        lines.append(f"  {f['action'].upper():4} {f['title']}: {f['detail']}  (seen by: {', '.join(f['evidence'])})")
    for line in lines:
        say(line)
    path = os.getenv("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as out:
            out.write(f"### Condense Guard: {v['verdict']}\n\n")
            for f in v["findings"]:
                out.write(f"- **{f['action']}** {f['title']}: `{f['detail'].replace('`', '')}`\n")


def cmd_open(a, api):
    api.send("job_started", a.sandbox, labels={"workload": a.workload, "machine": a.machine, "owner": a.owner})
    end = time.time() + 30
    while time.time() < end:
        v = api.verdict(a.sandbox)
        if v and v["status"] == "starting":
            say(f"job open for {a.sandbox}, rules: {', '.join(v['rules'])}")
            return 0
        time.sleep(0.5)
    say("Condense accepted the job but no verdict came back. Is the detect app running?")
    return 2


def cmd_run(a, api):
    end = time.time() + a.kit_timeout
    while not (v := api.verdict(a.sandbox)) or not v["kit_seen"]:
        if time.time() > end:
            say("the kit in the sandbox has not reported, so the agent was not started")
            return 2
        time.sleep(0.5)
    say(f"kit is reporting from {a.sandbox} (rules from {v['rules_source'] or 'unknown'})")

    log = PolicyLog(api, a.sandbox)
    if not a.no_policy_log:
        log.poll(baseline=True)     # fail here, before the agent runs, if the log cannot be read
    stop = threading.Event()
    if not a.no_policy_log:
        threading.Thread(target=log.loop, args=(stop,), daemon=True).start()

    child = subprocess.Popen(a.command)
    failed = lost = None
    while child.poll() is None:
        time.sleep(0.5)
        try:
            v, lost = api.verdict(a.sandbox), None
        except OSError as e:
            lost = lost or time.time()
            if time.time() - lost > 30:
                say(f"lost contact with Condense for 30 s, stopping: {e}")
                child.kill()
                child.wait()
                return 2
            continue
        if v and v["verdict"] == "fail":
            failed = v
            say("Condense says fail, stopping the agent now")
            child.kill()
            api.send("job_finished", a.sandbox)   # the removal below is ours, not the agent's
            if not a.keep:
                subprocess.run([SBX, "rm", "--force", a.sandbox], check=False)
                say(f"sandbox {a.sandbox} removed")
            break
    code = child.wait()
    stop.set()
    try:
        if not failed:
            time.sleep(a.settle)      # let the kit send its last events
            if not a.no_policy_log:
                log.poll()
            nonce = uuid.uuid4().hex  # comes back once every earlier event has been judged
            api.send("job_check", a.sandbox, {"nonce": nonce})
            end = time.time() + 30
            while (v := api.verdict(a.sandbox)) is None or v["nonce"] != nonce:
                if time.time() > end:
                    say("Condense did not answer the final check")
                    return 2
                time.sleep(0.3)
        final = failed or v
        report(final)
    finally:
        if not failed:
            try:
                api.send("job_finished", a.sandbox)
            except OSError:
                pass
    if final["verdict"] == "fail":
        return 1
    return code


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("open")
    o.add_argument("--workload", default="developer")
    o.add_argument("--machine", default=socket.gethostname().split(".")[0])
    o.add_argument("--owner", default="unknown")
    r = sub.add_parser("run")
    r.add_argument("--settle", type=float, default=3)
    r.add_argument("--kit-timeout", type=float, default=60)
    r.add_argument("--keep", action="store_true", help="keep the sandbox after a fail")
    r.add_argument("--no-policy-log", action="store_true", help="rely on the kit alone")
    for s in (o, r):
        s.add_argument("--sandbox", required=True)
    argv = sys.argv[1:]
    cut = argv.index("--") if "--" in argv else len(argv)
    a = p.parse_args(argv[:cut])
    a.command = argv[cut + 1:]
    if a.cmd == "run" and not a.command:
        p.error("run needs a command after --")
    try:
        return {"open": cmd_open, "run": cmd_run}[a.cmd](a, Condense())
    except KeyError as e:
        say(f"set {e} in the environment")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as e:
        say(f"cannot get an answer: {e}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
