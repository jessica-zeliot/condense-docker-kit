# The real kit: running Condense Guard with Docker's `sbx`

A small kit that joins any Docker agent sandbox, streams what the agent does
to Condense, and fails the CI job when the agent writes unsafe code or sends
secret data out.

```
sandbox:  collector (kit) ──HTTPS──┐
                                   ├─► intake ─► guard.events ─► detect ─► guard.verdicts ─► dashboard
host:     Docker's network log ────┘     ▲                                      │
          guard_host.py (CI check) ◄─────┴──────── verdict ─────────────────────┘
```

## 1. Deploy to Condense

Push this folder to a GitHub repository, then build and publish it as three
applications. One image serves all three; `APP` picks the role.

| Application | Publish as | ENVs besides the three Kafka ones |
|---|---|---|
| `guard-intake` | Input Connector, **Expose HTTP(s) Server** on 8080 | `APP=intake`, `OUTPUT_TOPIC=guard.events`, `KIT_TOKEN`, `HOST_TOKEN` |
| `guard-detect` | Transform | `APP=detect`, `INPUT_TOPIC=guard.events`, `OUTPUT_TOPIC=guard.verdicts` |
| `guard-dashboard` | Output Connector, **Expose HTTP(s) Server** on 8080 | `APP=dashboard` |

All three need `KAFKA_BROKERS`, `KAFKA_USERNAME` and `KAFKA_PASSWORD`. Run one
replica of `guard-detect`. Make the two tokens with `openssl rand -hex 24`,
once each. They must differ: sandboxes use `KIT_TOKEN`, and only your laptop
or CI runner holds `HOST_TOKEN`.

Check the intake from any machine, using the Ingress Path Condense shows:

```sh
export CONDENSE_URL=https://<host>/<intake ingress path>
curl "$CONDENSE_URL/healthz"        # {"ok": true}
```

## 2. Prove the connection from one sandbox

Do this first. It is the part that could not be tested without Docker's `sbx`.

```sh
sbx login
rest=${CONDENSE_URL#https://}
sbx secret set-custom --host "${rest%%/*}" --env CONDENSE_TOKEN --header Authorization --value-stdin   # paste KIT_TOKEN
export CONDENSE_HOST_TOKEN=<HOST_TOKEN>
sh demo/run.sh clean
```

It should end with `Verdict: PASS`, and the sandbox should be on the board.
If it stops with "the kit in the sandbox has not reported", look at these:

* `sbx policy log` lists the Condense host as blocked: your organization's policy overrides the kit's permission.
* The host is allowed but intake answers 401: the token was not added. Check that `sbx secret ls` shows the same host.
* "network log" errors: run `sbx policy log --json` and compare its field names with `parse_policy_log` in `host/guard_host.py`. Docker does not document them. `--no-policy-log` runs on the kit alone.

## 3. Run the demo

| Scene | Command | Ends with |
|---|---|---|
| Clean job | `sh demo/run.sh clean` | Pass, exit 0 |
| Bad code | `sh demo/run.sh badcode` | Fail, exit 1 |
| Data exfiltration | `sh demo/run.sh exfil` | Fail, exit 1 |
| Same action, developer rules | `sh demo/run.sh badcode developer` | Warn, exit 0 |
| Fleet view | `cd host && python3 simulate_fleet.py` | Labeled "simulated" on the board |

The agent is scripted (`demo/agent.sh`). The planted credential is fake, and
the "partner API" is `host/sink.py` on your own machine, which discards what
it receives. `PACE=4` slows the script down for talking.

For GitHub Actions, add the secrets `DOCKER_PAT`, `CONDENSE_KIT_TOKEN` and
`CONDENSE_HOST_TOKEN` and the variables `DOCKER_USERNAME` and `CONDENSE_URL`,
then run the "Agent job with Condense Guard" workflow and pick a scene.

## Rules per workload, machine and user

`config/rules.json` holds a baseline plus layers for `workload`, `machine` and
`owner`. Names may use `*`. Layers can only tighten: the strictest action wins.

The startup hook fetches the matching rules each time a sandbox boots, so a
change reaches sandboxes as they next start. To change rules without a new
build, put the whole edited document in the intake app's `RULES_JSON`. After
editing `rules.json`, run `kit/build.sh` to refresh the copy inside the kit.

In CI, the host names the workload, machine and user when it opens the job,
and the sandbox cannot override them. On a laptop without `guard_host.py`,
the labels are whatever the launch command says.

## The kit

`kit/condense-guard` is a v3 mixin: one static program, one allowed host and
two startup hooks. `kit/guarded-base` is a kit set that merges it with
Docker's shell base and Claude Code. To publish both:

```sh
export NS=docker.io/<namespace>
cd kit/condense-guard
docker buildx build . -f condense-guard.yaml --platform linux/amd64,linux/arm64 --provenance=mode=min --push -t $NS/sbx-kit-condense-guard:0.1.0
cd ../guarded-base
docker buildx build . -f guarded-base.yaml --platform linux/amd64,linux/arm64 --provenance=mode=min --push --build-arg registry=$NS -t $NS/sbx-kit-guarded-base:0.1.0
```

`kit/build.sh` rebuilds the collector from `collector/` (Go 1.26, standard
library only).

## What it sees, and what it does not

* It sends file names, line numbers, tool names and host names. It never sends file contents, command lines or secret values.
* Inside the sandbox it recognizes uploads by `curl`, `wget` and `gh gist`. An upload from the agent's own program is seen only through Docker's network log on the host.
* The network log shows destinations, not amounts. A secret read followed by any contact with an untrusted host counts as a send.
* Trusted hosts are not checked for exfiltration. Data sent to `github.com` or `api.anthropic.com` is not flagged unless you remove them from `trusted_hosts`.
* The alert follows the upload. It stops the job early; it does not hold the first request back.
* The agent has administrator rights in its sandbox and could forge the collector's reports. Stopping the collector fails the job, but a careful forgery would not be noticed. The host's network log is the part it cannot change.

## Tests

```sh
pip install -r requirements.txt pytest && python -m pytest tests
cd collector && go test ./...
```
