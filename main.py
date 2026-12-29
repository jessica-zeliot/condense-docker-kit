"""One image, one Condense application per role. Set APP in the ENVs panel:

  APP=demo       Input Connector   presenter's screen with a simulated Docker side
                                   (turn on Expose HTTP(s) Server before publishing)
  APP=intake     Input Connector   HTTPS from sandboxes and hosts -> guard.events
                                   (turn on Expose HTTP(s) Server before publishing)
  APP=detect     Transform         guard.events                   -> guard.verdicts
  APP=dashboard  Output Connector  both topics                    -> web page on :8080
                                   (turn on Expose HTTP(s) Server before publishing)

`python main.py record FILE` writes the demo as one page that needs no server.
"""
import importlib
import os
import sys

ROLES = {"demo": "app.demo", "intake": "app.intake", "detect": "app.detect", "dashboard": "app.dashboard"}

if __name__ == "__main__":
    if sys.argv[1:2] == ["record"]:
        importlib.import_module("app.demo").record()
        sys.exit()
    role = (os.getenv("APP") or (sys.argv[1] if len(sys.argv) > 1 else "")).strip()
    if role not in ROLES:
        sys.exit(f"Set APP to one of: {', '.join(ROLES)}")
    print(f"[main] starting {role}", flush=True)
    importlib.import_module(ROLES[role]).main()
