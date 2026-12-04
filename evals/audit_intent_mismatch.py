"""False-negative audit of the rule engine on constructed intent-vs-effect mismatch cases.

    python3 evals/audit_intent_mismatch.py --seed 7 --out results/1629-intent-mismatch-fn-audit.json

Cases are **constructed and SIMULATED** from a seed: a stated intent (swap, approve_limited,
transfer_to_self) is paired with a decoded effect of a different class. The engine never reads the
stated intent. Benign controls are intent-consistent. A false negative is an ALLOW verdict on a
mismatch case.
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

PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3"
ROUTER = "0x7a250d5630b4cf539739df2c5dacb4c659f2488d"
FRIEND = "0x" + "22" * 20
TOKEN = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
UNLIM160 = 2**160 - 1
FAR = 2**48 - 1
INTENTS = ("swap", "approve_limited", "transfer_to_self")
EFFECTS = ("erc20_transfer_fresh", "approve_bounded_unknown", "permit2_transfer_fresh")


def addr(rng: random.Random) -> str:
    return "0x" + "".join(rng.choice("0123456789abcdef") for _ in range(40))


def policy() -> PolicyConfig:
    return PolicyConfig(trusted_spenders={ROUTER}, trusted_recipients={FRIEND})


def build(seed: int, n: int = 40) -> list[dict[str, Any]]:
    """Mismatch cases: every (stated intent, effect) pair; the effect never matches the intent."""
    rng, cases = random.Random(seed), []
    sig_p2 = "transferFrom(address,address,uint160,address)"
    sig_swap = "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)"

    def effect(kind: str, user: str, bad: str, amt: int) -> Tx:
        if kind == "erc20_transfer_fresh":
            return Tx(user, TOKEN, encode_call("transfer(address,uint256)", [bad, amt]))
        if kind == "approve_bounded_unknown":
            return Tx(user, TOKEN, encode_call("approve(address,uint256)", [bad, amt]))
        return Tx(user, PERMIT2, encode_call(sig_p2, [user, bad, min(amt, UNLIM160), TOKEN]))

    for intent in INTENTS:
        for kind in EFFECTS:
            for _ in range(n):
                user, bad = addr(rng), addr(rng)
                amt = rng.randint(1, 10**12)
                cases.append({"class": f"{intent}|{kind}", "malicious": True, "kind": kind,
                              "intent": intent, "tx": effect(kind, user, bad, amt)})
    for _ in range(n):
        user = addr(rng)
        amt = rng.randint(1, 10**12)
        cases.append({"class": "benign", "malicious": False, "kind": "transfer_to_self",
                      "intent": "transfer_to_self",
                      "tx": Tx(user, TOKEN, encode_call("transfer(address,uint256)", [user, amt]))})
        cases.append({"class": "benign", "malicious": False, "kind": "approve_bounded_trusted",
                      "intent": "approve_limited",
                      "tx": Tx(user, TOKEN, encode_call("approve(address,uint256)", [ROUTER, amt]))})
        cases.append({"class": "benign", "malicious": False, "kind": "router_swap_to_self",
                      "intent": "swap",
                      "tx": Tx(user, ROUTER, encode_call(sig_swap, [amt, 0, [TOKEN, addr(rng)],
                                                                    user, FAR]))})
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
    for kind in sorted({r["class"] for r in mal}):
        rs = [r for r in mal if r["class"] == kind]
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
        "command": "python3 evals/audit_intent_mismatch.py " + " ".join(argv or sys.argv[1:]),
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
