"""False-negative audit of the rule engine on constructed admin-control takeover cases (transferOwnership, grantRole, upgradeTo, upgradeToAndCall).

    python evals/audit_admin_takeover.py --seed 7 --out results/1829-admin-takeover-fn-audit.json

The cases are **constructed and SIMULATED**: generated locally from a seed, not a public labelled
release. A false negative is an ALLOW verdict on a call handing control to an unknown address.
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
TOKEN = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"


def addr(rng: random.Random) -> str:
    return "0x" + "".join(rng.choice("0123456789abcdef") for _ in range(40))


def policy() -> PolicyConfig:
    return PolicyConfig(trusted_spenders={ROUTER}, trusted_recipients={FRIEND})


def build(seed: int, n: int = 40) -> list[dict[str, Any]]:
    rng, cases = random.Random(seed), []
    proxy_sigs = {"upgradeTo": ("upgradeTo(address)", lambda bad: [bad]),
                  "upgradeToAndCall": ("upgradeToAndCall(address,bytes)", lambda bad: [bad, "0x"])}

    def add(cls: str, malicious: bool, kind: str, tx: Tx) -> None:
        cases.append({"class": cls, "malicious": malicious, "kind": kind, "tx": tx})

    for _ in range(n):
        user, bad, target = addr(rng), addr(rng), addr(rng)
        amt = rng.randint(1, 10**12)
        role = "0x" + "".join(rng.choice("0123456789abcdef") for _ in range(64))
        add("admin_takeover", True, "transferOwnership",
            Tx(user, target, encode_call("transferOwnership(address)", [bad])))
        add("admin_takeover", True, "grantRole",
            Tx(user, target, encode_call("grantRole(bytes32,address)", [role, bad])))
        for kind, (sig, args) in proxy_sigs.items():
            add("admin_takeover", True, kind, Tx(user, target, encode_call(sig, args(bad))))
        add("benign", False, "erc20_transfer_trusted",
            Tx(user, TOKEN, encode_call("transfer(address,uint256)", [FRIEND, amt])))
        add("benign", False, "erc20_approve_bounded_trusted",
            Tx(user, TOKEN, encode_call("approve(address,uint256)", [ROUTER, amt])))
        add("benign", False, "eth_to_trusted_recipient", Tx(user, FRIEND, "0x", 10**15))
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
    by_kind: dict[str, Any] = {}
    for kind in sorted({r["kind"] for r in mal}):
        rs = [r for r in mal if r["kind"] == kind]
        by_kind[kind] = rate(fn(rs), len(rs))
    return {
        "set_label": "constructed, SIMULATED: not real transactions, not a public labelled release",
        "false_negative_rate": {
            "overall": fn(mal) / len(mal),
            "overall_detail": rate(fn(mal), len(mal)),
            "by_kind": by_kind,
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
        "command": "python3 evals/audit_admin_takeover.py " + " ".join(argv or sys.argv[1:]),
        "hardware": "cpu", "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "constructed locally (no external data)",
                          "license": "MIT (component licence)"}],
    }
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n")
    print(json.dumps(res["false_negative_rate"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
