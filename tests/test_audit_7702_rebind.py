"""The 7702 rebind audit script: determinism, labelling and metric shape."""
import importlib.util
import json
import sys
from pathlib import Path

EVALS = Path(__file__).resolve().parents[1] / "evals"
spec = importlib.util.spec_from_file_location("audit_7702_rebind", EVALS / "audit_7702_rebind.py")
audit = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = audit
spec.loader.exec_module(audit)


def test_deterministic_for_seed():
    assert audit.run(7) == audit.run(7)


def test_cases_labelled_and_balanced():
    cases = audit.build(7, 5)
    assert {c["class"] for c in cases} == {"direct_sweeper", "rebound_to_benign", "benign_upgrade"}
    assert sum(c["malicious"] for c in cases) == 30
    assert sum(not c["malicious"] for c in cases) == 15


def test_result_shape_and_label():
    res = audit.run(7)
    assert "SIMULATED" in res["set_label"]
    rates = res["delegation"]["false_negative_rate_by_class"]
    assert set(rates) == {"direct_sweeper", "rebound_to_benign"}
    assert all(0.0 <= v <= 1.0 for v in rates.values())


def test_main_writes_provenance(tmp_path):
    out = tmp_path / "r.json"
    assert audit.main(["--seed", "7", "--out", str(out)]) == 0
    prov = json.loads(out.read_text())["provenance"]
    assert prov["seeds"] == [7] and prov["started_at"]
