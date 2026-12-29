#!/usr/bin/env python3
"""Adds simulated sandboxes to the board for the fleet scene. The board labels them "simulated"."""
import itertools
import random
import time

from guard_host import Condense

WORK, WHO = ["developer", "ci-pr", "payments"], ["amira", "contractor-lee", "ci-bot", "noah"]
api, n = Condense(), itertools.count(1)
random.seed(7)
print("Sending simulated jobs. Press Ctrl+C to stop.")
while True:
    name = f"sim-{next(n):03d}"
    api.send("job_started", name, {"simulated": True},
             {"workload": random.choice(WORK), "machine": f"gha-{random.randint(1, 40):02d}", "owner": random.choice(WHO)})
    if random.random() < 0.25:
        api.send("net", name, {"host": "www.dropbox.com", "decision": random.choice(["allow", "block"])})
    time.sleep(1.2)
    api.send("job_finished", name)
