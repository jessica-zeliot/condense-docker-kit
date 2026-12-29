"""Input connector: HTTPS from sandboxes and their hosts -> guard.events.

  POST /ingest             a JSON event or an array of them
  GET  /rules              rule pack for ?workload=&machine=&owner=
  GET  /verdict/{sandbox}  latest verdict (host token only)
  GET  /healthz

There are two tokens because the two callers are not equally trusted.
KIT_TOKEN is the one a sandbox can use, so it may only send what the kit
sees. HOST_TOKEN stays on the laptop or CI runner; only it may report
Docker's network decisions, open and close a job, or read a verdict.
"""
import hmac
import json
import re
import sys
import threading
import time
import uuid

from aiohttp import web

from .kafka_env import dumps, ensure_topics, env, kafka_conf
from .rules import load, resolve
from .stream import follow

EVENTS = env("OUTPUT_TOPIC", "EVENTS_TOPIC", default="guard.events")
VERDICTS = env("VERDICTS_TOPIC", default="guard.verdicts")
KIT_KINDS = {"started", "heartbeat", "stopped", "code_finding", "secret_read", "upload"}
HOST_KINDS = {"job_started", "job_check", "job_finished", "net"}
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
LABEL = re.compile(r"^[A-Za-z0-9._@+-]{1,128}$")
DATA_KEYS = {"rule", "file", "line", "detail", "host", "tool", "decision", "count", "nonce",
             "rules_source", "version", "reason", "simulated"}

verdicts = {}


def clean(ev, source, doc, now):
    """Validate one event and return the record to publish, or raise ValueError."""
    if not isinstance(ev, dict):
        raise ValueError("event must be an object")
    kind, sandbox = ev.get("kind"), str(ev.get("sandbox") or "")
    if kind not in (KIT_KINDS if source == "kit" else HOST_KINDS):
        raise ValueError(f"a {source} token may not send kind {kind!r}")
    if not NAME.match(sandbox):
        raise ValueError("bad sandbox name")
    given = ev.get("labels") if isinstance(ev.get("labels"), dict) else {}
    labels = {}
    for k in ("workload", "machine", "owner"):
        v = str(given.get(k) or "unknown")
        labels[k] = v if LABEL.match(v) else "unknown"
    raw = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    data = {k: (v[:300] if isinstance(v, str) else v) for k, v in raw.items()
            if k in DATA_KEYS and isinstance(v, (str, int, float, bool))}
    ts = ev.get("ts")
    rec = {"v": 1, "id": uuid.uuid4().hex, "kind": kind, "source": source, "sandbox": sandbox,
           "sandbox_id": str(ev.get("sandbox_id") or "")[:128], "labels": labels, "data": data,
           "ts": int(ts) if isinstance(ts, (int, float)) and abs(ts - now) < 3600e3 else now, "rx": now}
    if kind in ("started", "job_started"):
        rec["policy"] = {k: v for k, v in resolve(doc, labels).items() if k not in ("code_rules", "popular_packages")}
    return rec


def make_app(kit_token, host_token, doc, produce):
    def who(request):
        got = request.headers.get("Authorization", "").removeprefix("Bearer ").strip().encode()
        if hmac.compare_digest(got, host_token.encode()):
            return "host"
        if hmac.compare_digest(got, kit_token.encode()):
            return "kit"
        raise web.HTTPUnauthorized(text="bad token")

    async def ingest(request):
        source = who(request)
        try:
            body = await request.json()
        except ValueError:
            raise web.HTTPBadRequest(text="body is not JSON")
        items = body if isinstance(body, list) else [body]
        if len(items) > 500:
            raise web.HTTPRequestEntityTooLarge(max_size=500, actual_size=len(items))
        now = int(time.time() * 1000)
        try:
            recs = [clean(e, source, doc, now) for e in items]
        except ValueError as e:
            raise web.HTTPBadRequest(text=str(e))
        try:
            for r in recs:
                produce(r)
        except BufferError:
            raise web.HTTPServiceUnavailable(text="Kafka queue is full")
        return web.json_response({"accepted": len(recs)})

    async def rules(request):
        who(request)
        labels = {k: request.query.get(k, "") for k in ("workload", "machine", "owner")}
        return web.json_response(resolve(doc, labels))

    async def verdict(request):
        if who(request) != "host":
            raise web.HTTPForbidden(text="host token only")
        v = verdicts.get(request.match_info["sandbox"])
        return web.json_response(v) if v else web.json_response({"error": "no verdict yet"}, status=404)

    async def healthz(_):
        return web.json_response({"ok": True})

    app = web.Application(client_max_size=1024 * 1024)
    app.add_routes([web.post("/ingest", ingest), web.get("/rules", rules),
                    web.get("/verdict/{sandbox}", verdict), web.get("/healthz", healthz)])
    return app


def main():
    kit, host = env("KIT_TOKEN", default=""), env("HOST_TOKEN", default="")
    if len(kit) < 16 or len(host) < 16 or kit == host:
        sys.exit("Set KIT_TOKEN and HOST_TOKEN to two different values of 16 characters or more")
    from confluent_kafka import Producer
    doc = load()
    ensure_topics([EVENTS, VERDICTS])
    prod = Producer(kafka_conf(**{"linger.ms": 5, "acks": "all"}))

    def failed(err, _msg):
        if err:
            print(f"intake: event not stored: {err}", flush=True)

    def produce(rec):
        prod.produce(EVENTS, dumps(rec), key=rec["sandbox"].encode(), on_delivery=failed)
        prod.poll(0)

    def on_verdict(_topic, v, _live):
        verdicts[v["sandbox"]] = v

    threading.Thread(target=follow, args=([VERDICTS], on_verdict), daemon=True).start()
    port = int(env("PORT", default="8080"))
    print(f"intake: :{port} -> {EVENTS}", flush=True)
    web.run_app(make_app(kit, host, doc, produce), host="0.0.0.0", port=port, print=None)
