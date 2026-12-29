"""Output connector: the live board. Serves / and an event stream at /events.

Condense serves the page under a sub-path (the Ingress Path), so every URL in
it is relative.
"""
import asyncio
import json
import threading
import time
from collections import deque
from pathlib import Path

from aiohttp import web

from .kafka_env import ensure_topics, env, kafka_conf  # noqa: F401
from .stream import follow

EVENTS = env("EVENTS_TOPIC", default="guard.events")
VERDICTS = env("VERDICTS_TOPIC", default="guard.verdicts")
STATIC = Path(__file__).resolve().parent / "static"

lock = threading.Lock()
boxes, feed, seen = {}, deque(maxlen=60), {"events": 0, "times": deque(maxlen=5000)}


def handle(topic, rec, live):
    with lock:
        if topic == VERDICTS:
            boxes[rec["sandbox"]] = rec
            if len(boxes) > 300:
                boxes.pop(min(boxes, key=lambda k: boxes[k]["updated"]))
            return
        seen["events"] += 1
        if live:
            seen["times"].append(time.time())
        if rec["kind"] not in ("heartbeat", "job_check"):
            feed.appendleft({k: rec[k] for k in ("id", "kind", "source", "sandbox", "data", "ts")})


def snapshot():
    now = time.time()
    with lock:
        rate = sum(1 for t in seen["times"] if t > now - 10) / 10
        return {"now": int(now * 1000), "events": seen["events"], "rate": rate, "feed": list(feed),
                "boxes": sorted(boxes.values(), key=lambda b: (b["simulated"], -b["started"]))[:120]}


async def events(request):
    resp = web.StreamResponse(headers={"Content-Type": "text/event-stream", "Cache-Control": "no-cache",
                                       "X-Accel-Buffering": "no"})   # stop the ingress buffering it
    await resp.prepare(request)
    try:
        while True:
            await resp.write(f"data: {json.dumps(snapshot())}\n\n".encode())
            await asyncio.sleep(0.5)
    except (ConnectionResetError, asyncio.CancelledError):
        pass
    return resp


def main():
    ensure_topics([EVENTS, VERDICTS])
    threading.Thread(target=follow, args=([EVENTS, VERDICTS], handle), daemon=True).start()

    async def index(_):
        return web.FileResponse(STATIC / "index.html")

    async def state(_):
        return web.json_response(snapshot())

    app = web.Application()
    app.add_routes([web.get("/", index), web.get("/events", events), web.get("/state", state)])
    port = int(env("PORT", default="8080"))
    print(f"dashboard: http://0.0.0.0:{port}", flush=True)
    web.run_app(app, host="0.0.0.0", port=port, print=None)
