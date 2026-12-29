"""Transform: guard.events -> guard.verdicts.

Joins what the kit saw inside a sandbox with what Docker's proxy decided
outside it, and keeps one verdict per sandbox: pass, warn or fail.

The rule that needs a stream: a secret file is read, and within window_s the
same sandbox sends data to a host that is not on its trusted list. Neither
event is wrong alone.
"""
import time
import uuid

from .kafka_env import dumps, ensure_topics, env, kafka_conf
from .rules import ORDER
from .stream import follow

EVENTS = env("INPUT_TOPIC", "EVENTS_TOPIC", default="guard.events")
VERDICTS = env("OUTPUT_TOPIC", "VERDICTS_TOPIC", default="guard.verdicts")
SILENCE_MS = float(env("SILENCE_S", default="20")) * 1000
SKEW_MS = 5000          # an upload can be seen just before the read that feeds it
VERDICT = {0: "pass", 1: "warn", 2: "fail"}
TITLES = {
    "tls_check_disabled": "TLS certificate checks turned off",
    "lookalike_package": "Package name imitates a popular one",
    "hardcoded_secret": "Secret written into code",
    "secret_then_upload": "Secret read, then data sent out",
    "secret_then_blocked": "Secret read, then a blocked connection",
    "forbidden_host": "Tried to reach a forbidden host",
    "went_silent": "Collector stopped reporting",
}
LOCAL = {"localhost", "127.0.0.1", "host.docker.internal"}


def bare(host):
    h = str(host or "").lower().split("://")[-1].split("/")[0]
    h = h.rsplit(":", 1)[0] if h.count(":") == 1 else h
    return "host.docker.internal" if h in LOCAL else h


class Sandbox:
    def __init__(self, ev):
        self.name = ev["sandbox"]
        self.id = ev.get("sandbox_id") or ""
        self.labels = ev["labels"]
        self.policy = ev.get("policy")
        self.host_managed = ev["kind"] == "job_started"
        self.simulated = bool(ev["data"].get("simulated"))
        self.started = ev["ts"]
        self.kit_seen = False
        self.status = "starting"
        self.last_kit_rx = None
        self.asked = False
        self.findings = {}
        self.reads, self.sends = [], []
        self.nonce = None
        self.events = 0
        self.blocked = 0
        self.rules_source = None

    def action(self, rule):
        # No rule pack yet means we cannot judge, so the strict answer applies.
        return self.policy["actions"].get(rule, "warn") if self.policy else "fail"

    def find(self, rule, key, detail, ev, evidence):
        action = self.action(rule)
        if action == "allow":
            return False
        k = f"{rule}|{key}"
        old = self.findings.get(k)
        if old:
            if evidence in old["evidence"]:
                return False
            old["evidence"].append(evidence)
            return True
        self.findings[k] = {"rule": rule, "title": TITLES.get(rule, rule), "action": action, "detail": detail,
                            "evidence": [evidence], "ts": ev["ts"], "rx": ev["rx"], "decided": int(time.time() * 1000)}
        return True

    def pair(self):
        """Match secret reads with later sends inside the window."""
        changed = False
        window = (self.policy or {}).get("window_s", 120) * 1000
        for r in self.reads:
            for s in self.sends:
                if -SKEW_MS <= s["ts"] - r["ts"] <= window:
                    blocked = s["blocked"]
                    rule = "secret_then_blocked" if blocked else "secret_then_upload"
                    verb = "Docker blocked" if blocked else "data went to"
                    changed |= self.find(rule, s["host"], f'{r["file"]} was read, then {verb} {s["host"]}', s["ev"], s["evidence"])
        return changed

    def apply(self, ev):
        """Update state; return True when the verdict record changed."""
        kind, d = ev["kind"], ev["data"]
        if kind == "silent":
            self.status = "silent"
            return self.find("went_silent", "heartbeat", d.get("detail"), ev, "heartbeat")
        self.events += 1
        if ev["source"] == "kit":
            first = not self.kit_seen
            self.kit_seen, self.last_kit_rx, self.asked = True, ev["rx"], False
            if kind == "stopped":
                # Nothing should stop the collector while the host's job is open.
                if self.host_managed and self.status != "finished":
                    self.find("went_silent", "stopped", "it was stopped while the job was running", ev, "kit")
                if self.status != "finished":
                    self.status = "stopped"
                return True
            changed = first or self.status != "running"
            self.status = "running"
            if kind == "started":
                self.id = ev.get("sandbox_id") or self.id
                self.rules_source = d.get("rules_source")
                if not self.host_managed:
                    self.labels, self.policy = ev["labels"], ev.get("policy")
                return True
            if kind == "code_finding":
                where = f'{d.get("file")}:{d.get("line")}' if d.get("line") else str(d.get("file"))
                text = f'{where} ({d["detail"]})' if d.get("detail") else where
                return self.find(str(d.get("rule")), where, text, ev, "kit") or changed
            if kind == "secret_read":
                self.reads = (self.reads + [{"ts": ev["ts"], "file": d.get("file")}])[-50:]
                return self.pair() or changed
            if kind == "upload":
                return self.sent(ev, bare(d.get("host")), False, "kit") or changed
            return changed
        if kind == "job_check":
            self.nonce = d.get("nonce")
            return True
        if kind == "job_finished":
            self.status = "finished"
            return True
        if kind == "net":
            blocked = d.get("decision") == "block"
            self.blocked += int(d.get("count") or 1) if blocked else 0
            return self.sent(ev, bare(d.get("host")), blocked, "host log") or blocked
        return True

    def sent(self, ev, host, blocked, evidence):
        policy = self.policy or {}
        if not host or host in map(bare, policy.get("trusted_hosts", [])):
            return False
        self.sends = (self.sends + [{"ts": ev["ts"], "host": host, "blocked": blocked, "evidence": evidence, "ev": ev}])[-50:]
        changed = self.pair()
        if host in policy.get("forbidden_hosts", []):
            changed |= self.find("forbidden_host", host, host, ev, evidence)
        return changed

    def silence(self, now):
        """Return an event to publish when the heartbeat has stopped."""
        if self.status != "running" or self.asked or now - self.last_kit_rx <= SILENCE_MS:
            return None
        self.asked = True
        return {"v": 1, "id": uuid.uuid4().hex, "kind": "silent", "source": "detect", "sandbox": self.name,
                "sandbox_id": self.id, "labels": self.labels, "ts": int(now), "rx": int(now),
                "data": {"detail": f"no heartbeat for {SILENCE_MS / 1000:g} s"}}

    def record(self):
        found = sorted(self.findings.values(), key=lambda f: (-ORDER[f["action"]], f["ts"]))
        return {"sandbox": self.name, "sandbox_id": self.id, "labels": self.labels, "simulated": self.simulated,
                "verdict": VERDICT[max((ORDER[f["action"]] for f in found), default=0)],
                "status": self.status, "kit_seen": self.kit_seen, "host_managed": self.host_managed,
                "rules": (self.policy or {}).get("applied", []), "rules_source": self.rules_source,
                "findings": found[:50], "events": self.events, "blocked": self.blocked, "nonce": self.nonce,
                "started": self.started, "updated": int(time.time() * 1000)}


class Detector:
    def __init__(self, emit, raise_event):
        self.boxes, self.emit, self.raise_event = {}, emit, raise_event

    def on_event(self, ev):
        name, kind = ev["sandbox"], ev["kind"]
        box = self.boxes.get(name)
        # The host opens a job with a clean record. A sandbox cannot do that to
        # a job the host is managing, or it could wipe its own failed verdict.
        fresh = box is None or kind == "job_started" or (
            kind == "started" and not box.host_managed and ev.get("sandbox_id") != box.id)
        if fresh:
            box = self.boxes[name] = Sandbox(ev)
        if box.apply(ev) or fresh:
            self.emit(box.record())

    def tick(self):
        now = time.time() * 1000
        for box in self.boxes.values():
            ev = box.silence(now)
            if ev:
                # Through the topic, so a restart replays it like any other event.
                self.raise_event(ev)


def main():
    from confluent_kafka import Producer
    ensure_topics([EVENTS, VERDICTS])
    prod = Producer(kafka_conf(**{"linger.ms": 2, "acks": "all"}))

    def send(topic, rec):
        prod.produce(topic, dumps(rec), key=rec["sandbox"].encode())
        prod.poll(0)

    det = Detector(lambda rec: send(VERDICTS, rec), lambda ev: send(EVENTS, ev))
    print(f"detect: {EVENTS} -> {VERDICTS}", flush=True)

    def tick():
        det.tick()
        prod.poll(0)

    follow([EVENTS], lambda _t, ev, _live: det.on_event(ev), tick)
