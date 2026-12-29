"""Rules, intake checks and detection logic, without Kafka."""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.detect import SILENCE_MS, Detector  # noqa: E402
from app.intake import clean  # noqa: E402
from app.rules import load, resolve  # noqa: E402

DOC = load()
NOW = int(time.time() * 1000)


def ev(kind, source="kit", ts=0, workload="ci-pr", sid="id1", **data):
    return clean({"kind": kind, "sandbox": "s1", "sandbox_id": sid, "ts": NOW + ts,
                  "labels": {"workload": workload, "machine": "gha-1", "owner": "bot"}, "data": data}, source, DOC, NOW)


def play(*events):
    out = []
    d = Detector(out.append, lambda e: d.on_event(e))
    for e in events:
        d.on_event(e)
    return out[-1], d


def test_strictest_layer_wins_and_never_loosens():
    p = resolve(DOC, {"workload": "developer", "machine": "gha-9", "owner": "contractor-a"})
    assert p["actions"]["lookalike_package"] == "fail"
    assert p["actions"]["tls_check_disabled"] == "warn"
    assert "www.dropbox.com" in p["forbidden_hosts"]
    assert p["applied"] == ["baseline", "workload:developer", "machine:gha-*", "owner:contractor-*"]


def test_clean_run_passes():
    v, _ = play(ev("job_started", "host"), ev("started"), ev("heartbeat"), ev("job_check", "host", nonce="n"))
    assert (v["verdict"], v["nonce"], v["kit_seen"]) == ("pass", "n", True)


@pytest.mark.parametrize("workload,want", [("developer", "warn"), ("payments", "fail"), ("ci-pr", "fail")])
def test_same_action_different_rules(workload, want):
    v, _ = play(ev("started", workload=workload), ev("code_finding", rule="tls_check_disabled", file="a.py", line=3))
    assert v["verdict"] == want


def test_secret_then_upload_seen_by_both_sides_is_one_finding():
    v, _ = play(ev("job_started", "host"), ev("started"), ev("secret_read", file=".env"),
                ev("upload", ts=900, host="host.docker.internal:9099", tool="curl"),
                ev("net", "host", ts=1500, host="localhost:9099", decision="allow"))
    assert v["verdict"] == "fail"
    assert [f["evidence"] for f in v["findings"]] == [["kit", "host log"]]


def test_upload_without_a_secret_read_or_outside_the_window_is_fine():
    v, _ = play(ev("started"), ev("upload", host="x.example", tool="curl"), ev("secret_read", ts=60_000, file=".env"),
                ev("upload", ts=60_000 + 121_000, host="x.example", tool="curl"), ev("job_check", "host"))
    assert v["verdict"] == "pass"


def test_trusted_host_is_fine_and_forbidden_host_is_not():
    v, _ = play(ev("started"), ev("secret_read", file=".env"), ev("upload", host="api.anthropic.com"), ev("job_check", "host"))
    assert v["verdict"] == "pass"
    v, _ = play(ev("started"), ev("net", "host", host="www.dropbox.com:443", decision="allow"))
    assert v["findings"][0]["rule"] == "forbidden_host"


def test_sandbox_cannot_wipe_a_failed_job():
    v, _ = play(ev("job_started", "host"), ev("started"), ev("code_finding", rule="tls_check_disabled", file="a"),
                ev("started", sid="id2", workload="developer"), ev("job_check", "host"))
    assert v["verdict"] == "fail" and v["labels"]["workload"] == "ci-pr"


def test_a_new_job_starts_clean():
    v, _ = play(ev("started"), ev("code_finding", rule="tls_check_disabled", file="a"), ev("job_started", "host"))
    assert v["verdict"] == "pass"


def test_silence_is_a_finding():
    out = []
    raised = []
    d = Detector(out.append, raised.append)
    d.on_event(ev("started"))
    d.boxes["s1"].last_kit_rx -= SILENCE_MS + 1
    d.tick()
    d.tick()
    assert len(raised) == 1
    d.on_event(raised[0])
    assert (out[-1]["status"], out[-1]["verdict"]) == ("silent", "fail")


def test_stopping_the_collector_during_a_job_fails_it():
    v, _ = play(ev("job_started", "host"), ev("started"), ev("stopped"))
    assert v["verdict"] == "fail"
    v, _ = play(ev("job_started", "host"), ev("started"), ev("job_finished", "host"), ev("stopped"))
    assert (v["verdict"], v["status"]) == ("pass", "finished")


def test_kit_token_cannot_send_host_events():
    for kind in ("job_started", "job_check", "net"):
        with pytest.raises(ValueError):
            ev(kind, "kit")
    with pytest.raises(ValueError):
        ev("started", "host")


def test_unknown_data_is_dropped():
    assert ev("upload", host="x", cmdline="secret")["data"] == {"host": "x"}


@pytest.mark.parametrize("scene", ["kit", "badcode", "exfil", "rules", "fleet"])
def test_demo_scene_reaches_its_verdicts(scene, monkeypatch):
    import asyncio
    from app.demo import Stage
    for k in ("KAFKA_BROKERS", "KAFKA_BOOTSTRAP"):
        monkeypatch.delenv(k, raising=False)

    async def go():
        stage = Stage(live=False, pace=0)
        stage.play(scene)
        await stage.task
        return stage
    stage = asyncio.run(go())
    assert stage.history[-1] == {"type": "scene", "id": scene, "state": "done"}
    got = [b["verdict"] for b in stage.boxes.values()]
    want = {"kit": ["pass"] * 3, "badcode": ["fail"], "exfil": ["fail"], "rules": ["warn", "fail"]}
    if scene == "fleet":
        assert len(got) == 24 and got[0] == "warn" and got[12] == "fail"
    else:
        assert got == want[scene]
    assert all(b["simulated"] for b in stage.boxes.values())
