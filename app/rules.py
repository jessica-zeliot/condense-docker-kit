"""Resolve the rule pack for one sandbox from its workload, machine and user.

Layers add up and the strictest action wins, so a more specific layer can
tighten the baseline but never loosen it.
"""
import copy
import json
from fnmatch import fnmatchcase
from pathlib import Path

from .kafka_env import env

ORDER = {"allow": 0, "warn": 1, "fail": 2}
FILE = Path(__file__).resolve().parent.parent / "config" / "rules.json"


def load():
    """rules.json, or the whole document from RULES_JSON when that is set."""
    raw = env("RULES_JSON")
    doc = json.loads(raw) if raw else json.loads(FILE.read_text())
    for layer in [doc["baseline"], *(p for k in ("workload", "machine", "owner") for p in doc.get(k, {}).values())]:
        bad = {a for a in layer.get("actions", {}).values() if a not in ORDER}
        if bad:
            raise ValueError(f"unknown action in rules: {bad}")
    return doc


def resolve(doc, labels):
    policy = copy.deepcopy(doc["baseline"])
    applied = ["baseline"]
    for level in ("workload", "machine", "owner"):
        name = str(labels.get(level) or "")
        for pattern, layer in doc.get(level, {}).items():
            if not fnmatchcase(name, pattern):
                continue
            applied.append(f"{level}:{pattern}")
            for rule, action in layer.get("actions", {}).items():
                if ORDER[action] > ORDER[policy["actions"].get(rule, "allow")]:
                    policy["actions"][rule] = action
            for key in ("forbidden_hosts", "secret_paths", "code_rules"):
                policy[key] += [x for x in layer.get(key, []) if x not in policy[key]]
            if level == "workload":      # only a workload may add trusted hosts
                policy["trusted_hosts"] += layer.get("trusted_hosts", [])
    policy["applied"] = applied
    return policy
