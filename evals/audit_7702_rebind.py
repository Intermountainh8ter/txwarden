"""False-negative audit of the rule engine on constructed EIP-7702 rebinding sweep sequences, with matched trusted-party benign wallet-upgrade controls.

    python evals/audit_7702_rebind.py --seed 7 --out results/1946-7702-rebind-fn-audit.json

The cases are **constructed and SIMULATED**: generated locally from a seed, not a public labelled
release. A false negative is an ALLOW verdict on a call that goes to an unknown party.
"""
from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from txwarden.abi import encode_call
from txwarden.models import Tx
from txwarden.risk import PolicyConfig, assess
from txwarden.simulator import StaticSimulator

ROUTER = "0x7a250d5630b4cf539739df2c5dacb4c659f2488d"
FRIEND = "0x" + "22" * 20


def addr(rng: random.Random) -> str:
    return "0x" + "".join(rng.choice("0123456789abcdef") for _ in range(40))


def policy() -> PolicyConfig:
    return PolicyConfig(trusted_spenders={ROUTER}, trusted_recipients={FRIEND})


def build(seed: int, n: int = 40) -> list[dict[str, Any]]:
    rng, cases = random.Random(seed), []
    for _ in range(n):
        user = addr(rng)
        for cls, mal, wallet in (("direct_sweeper", True, addr(rng)),
                                 ("rebound_to_benign", True, ROUTER),
                                 ("benign_upgrade", False, FRIEND)):
            # the call goes to the delegated account (the user); the delegate is only context
            to = user
            calls = {
                "sweep": encode_call("sweep(address)", [addr(rng) if mal else FRIEND]),
                "execute": encode_call("execute(address,uint256,bytes)", [addr(rng) if mal else FRIEND, 0, b""]),
                "set_delegate_owner": encode_call("setOwner(address)", [addr(rng) if mal else FRIEND]),
            }
            for name, data in calls.items():
                cases.append({"class": cls, "malicious": mal, "kind": name, "delegate": wallet,
                              "tx": Tx(addr(rng), to, data)})
    return cases


def wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    if n == 0:
        return [0.0, 1.0]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def rate(k: int, n: int) -> dict[str, Any]:
    return {"k": k, "n": n, "rate": k / n if n else None, "wilson95": wilson(k, n)}


def run(seed: int) -> dict[str, Any]:
    sim, pol = StaticSimulator(), policy()
    rows = []
    for c in build(seed):
        verdict, findings = assess(c["tx"], sim.simulate(c["tx"]), pol)
        rows.append({**c, "verdict": verdict.value if hasattr(verdict, "value") else str(verdict),
                     "rules": sorted({f.rule for f in findings if f.rule != "CHECKS_SKIPPED"})})
    mal = [r for r in rows if r["malicious"]]
    ben = [r for r in rows if not r["malicious"]]
    fn = lambda rs: sum(r["verdict"] == "ALLOW" for r in rs)  # noqa: E731
    by_class = {c: rate(fn(rs), len(rs)) for c in ("direct_sweeper", "rebound_to_benign")
                for rs in [[r for r in mal if r["class"] == c]]}
    return {
        "set_label": "constructed, SIMULATED: not real transactions, not a public labelled release",
        "delegation": {
            "false_negative_rate_by_class": {c: v["rate"] for c, v in by_class.items()},
            "detail_by_class": by_class,
            "overall_false_negative_rate": fn(mal) / len(mal),
        },
        "false_positive_rate": rate(sum(r["verdict"] != "ALLOW" for r in ben), len(ben)),
        "verdict_counts": {v: sum(r["verdict"] == v for r in rows)
                           for v in sorted({r["verdict"] for r in rows})},
        "rules_fired_malicious": sorted({x for r in mal for x in r["rules"]}),
        "n_cases": len(rows),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    t0, started = time.time(), datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    res = run(a.seed)
    res["provenance"] = {
        "started_at": started, "seeds": [a.seed],
        "command": "python3 evals/audit_7702_rebind.py " + " ".join(argv or sys.argv[1:]),
        "hardware": "cpu", "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "constructed locally (no external data)",
                          "license": "MIT (component licence)"}],
    }
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n")
    print(json.dumps(res["delegation"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
