"""Follow topics from REPLAY_HOURS ago, so a restarted app rebuilds its state."""
import json
import os
import time
import uuid

from .kafka_env import env, kafka_conf


def follow(topics, handle, tick=None):
    """Call handle(topic, record, live) for every record, and tick() between polls once caught up.

    `live` is False for records that were written before this process started.
    A failure ends the process, so Condense restarts it instead of leaving a
    half-working app.
    """
    try:
        _follow(topics, handle, tick)
    except Exception as e:  # noqa: BLE001
        print(f"stream stopped: {e!r}", flush=True)
        os._exit(1)


def _follow(topics, handle, tick):
    from confluent_kafka import Consumer, TopicPartition
    start = int(time.time() * 1000)
    since = start - int(float(env("REPLAY_HOURS", default="2")) * 3600e3)
    cons = Consumer(kafka_conf(**{"group.id": f"guard-{uuid.uuid4().hex[:8]}", "enable.auto.commit": False,
                                  "auto.offset.reset": "latest"}))
    parts = []
    while len({p.topic for p in parts}) < len(set(topics)):
        meta = cons.list_topics(timeout=15).topics
        parts = [TopicPartition(t, p, since) for t in topics if t in meta and not meta[t].error for p in meta[t].partitions]
        if len({p.topic for p in parts}) < len(set(topics)):
            print(f"waiting for topics {topics}", flush=True)
            time.sleep(3)
    first = cons.offsets_for_times(parts, timeout=15)
    cons.assign(first)
    # History still to read: partitions whose first offset is before their current end.
    ends = {(p.topic, p.partition): cons.get_watermark_offsets(p, timeout=15)[1] for p in first}
    ends = {(p.topic, p.partition): ends[p.topic, p.partition] for p in first
            if 0 <= p.offset < ends[p.topic, p.partition]}
    caught_up = False
    while True:
        m = cons.poll(0.2)
        if m is not None and not m.error():
            try:
                rec = json.loads(m.value())
            except ValueError:
                rec = None
            if isinstance(rec, dict) and rec.get("sandbox"):
                handle(m.topic(), rec, m.timestamp()[1] >= start)
        if not caught_up:
            pos = {(p.topic, p.partition): p.offset for p in cons.position(parts)}
            caught_up = all(pos[k] >= end for k, end in ends.items())
        elif tick:
            tick()
