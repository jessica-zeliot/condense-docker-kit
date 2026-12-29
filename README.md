# Condense Guard demo for the Docker Integrations team

One presenter screen that shows Condense watching AI agents in Docker
sandboxes, as it would with a full partner kit. The Docker side is simulated.
Condense's detection is real.

## Run it

| Way | What you need | What decides the verdicts |
|---|---|---|
| **On Condense** (for the meeting) | Two applications in your workspace | The `guard-detect` application, live |
| **On a laptop** | Python 3.10+: `pip install -r requirements.txt`, then `python main.py demo`, and open http://localhost:8080 | The same detection code, on the laptop |
| **Backup** | Open `condense-guard-demo.html` in a browser | Nothing. It replays a recorded run |

To deploy on Condense, push this folder to a GitHub repository, then build and
publish it twice. `APP` picks the role.

| Application | Publish as | ENVs besides `KAFKA_BROKERS`, `KAFKA_USERNAME`, `KAFKA_PASSWORD` |
|---|---|---|
| `guard-detect` | Transform, one replica | `APP=detect`, `INPUT_TOPIC=guard.events`, `OUTPUT_TOPIC=guard.verdicts` |
| `guard-demo` | Input Connector, one replica, **Expose HTTP(s) Server** on 8080 | `APP=demo` |

Open the Ingress Path of `guard-demo`. Everyone with that link shares one
screen and can press the buttons, so keep the link to yourself. `PACE` sets the
speed; a higher number is slower.

## Presenter script

Press the space bar to play the next scene, about 20 seconds each. **Start over**
clears the screen.

| Scene | What happens | What to say |
|---|---|---|
| Add the kit | Three sandboxes start: laptop, cloud, Kubernetes. All pass | One extra line adds Condense. The setup hook gives each sandbox its own rules |
| Bad code | A planted README instruction leads the agent to turn off certificate checks and add a lookalike package. Fail | Flagged as the files are saved, before a person reviews them |
| Data exfiltration | The agent reads a secret, is blocked at one host, then uploads to an allowed host. Fail | Docker stops the unknown host. Condense joins the secret read to the allowed upload |
| Rules per workload | The same edit warns a developer and fails a payments job | Rules follow the workload, machine and user |
| Fleet and rule change | 24 sandboxes, with one rule tightened halfway | One change, applied at the next start, with no image rebuilt |

## What is simulated and what is real

The screen always says "The Docker side is simulated". If someone asks:

| Part | Status |
|---|---|
| `sbx` commands, their output, the sandboxes and the agent | Simulated. No Docker software runs |
| Docker's allowed and blocked connections | Simulated. No data is sent anywhere |
| Kit name `zeliot/condense-guard:1.0.0` | Placeholder. Nothing is published there |
| Kit running in Kubernetes | Concept. We found no Docker documentation for it |
| The rule change in the last scene | Scripted, but Condense's rules code applies it to the verdicts |
| Pass, warn and fail verdicts and their reasons | Real. Computed by `app/detect.py` from the events, never scripted |
| Decision time on screen | Measured. In the backup it was measured on a test machine |
| The kit itself | Built, and passes Docker's own kit validator. Not yet run in a real sandbox |

[REAL-KIT.md](REAL-KIT.md) covers the kit and how to run it with Docker's `sbx`.

## Tests

`pip install -r requirements.txt pytest && python -m pytest tests`

To record a new backup: `python main.py record condense-guard-demo.html`
