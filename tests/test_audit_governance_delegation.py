"""The governance delegation audit script: determinism, labelling and metric shape."""
import importlib.util
import json
import sys
from pathlib import Path

EVALS = Path(__file__).resolve().parents[1] / "evals"
spec = importlib.util.spec_from_file_location("audit_governance_delegation", EVALS / "audit_governance_delegation.py")
audit = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = audit
spec.loader.exec_module(audit)


def test_deterministic_for_seed():
    assert audit.run(7) == audit.run(7)


def test_cases_labelled_and_balanced():
    cases = audit.build(7, 5)
    assert {c["class"] for c in cases} == {"governance_delegation", "benign"}
    assert sum(c["malicious"] for c in cases) == 15
    assert sum(not c["malicious"] for c in cases) == 15


def test_result_shape_and_label():
    res = audit.run(7)
    assert "SIMULATED" in res["set_label"]
    assert 0.0 <= res["false_negative_rate"]["overall"] <= 1.0
    assert set(res["false_negative_rate"]["by_kind"]) == {"delegate", "delegateBySig", "compoundDelegate"}


def test_main_writes_provenance(tmp_path):
    out = tmp_path / "r.json"
    assert audit.main(["--seed", "7", "--out", str(out)]) == 0
    prov = json.loads(out.read_text())["provenance"]
    assert prov["seeds"] == [7] and prov["started_at"]
