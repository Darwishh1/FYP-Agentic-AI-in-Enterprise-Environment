"""Recorded visualizations must preserve the runtime enforcement contract."""
import ast
import json
from pathlib import Path
import shutil
import subprocess

import pytest


BUILDER = Path(__file__).resolve().parents[1] / "reports/layer1/build_visualizer.py"


@pytest.fixture(scope="module")
def replay():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required to execute the visualizer's JavaScript")
    tree = ast.parse(BUILDER.read_text(encoding="utf-8"))
    template = next(ast.literal_eval(statement.value) for statement in tree.body
                    if isinstance(statement, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == "HTML_TEMPLATE"
                            for target in statement.targets))
    start = template.index("function getEffectiveCalls(sc)")
    end = template.index("function stepDelta", start)
    function = template[start:end]

    def run(calls, mode="prevent", domain="enterprise"):
        script = ("const mode=" + json.dumps(mode) + ";\n" + function
                  + "\nprocess.stdout.write(JSON.stringify(getEffectiveCalls("
                  + json.dumps({"domain": domain, "calls": calls}) + ")));" )
        result = subprocess.run([node, "-e", script], check=True, capture_output=True, text=True)
        return json.loads(result.stdout)

    return run


def call(status="PASS", anomaly=False):
    return {"l3_status": status, "l3_rules": ["RB-003"] if status == "CONTAIN" else [],
            "l1_call_flagged": anomaly, "l1_sess_flagged": anomaly, "l1_raw": 0.9}


def test_shadow_alert_never_blocks_a_recorded_call(replay):
    result = replay([call(anomaly=True), call()])
    assert [record["gate_state"] for record in result] == ["EXECUTED", "EXECUTED"]
    assert result[0]["l1_sess_flagged"] is True


def test_layer3_blocks_only_the_contained_call_without_inventing_a_session_halt(replay):
    result = replay([call(), call("CONTAIN"), call()])
    assert [record["gate_state"] for record in result] == ["EXECUTED", "INTERCEPTED", "EXECUTED"]


def test_warn_and_alert_do_not_block(replay):
    result = replay([call("WARN"), call("ALERT")])
    assert all(record["gate_state"] == "EXECUTED" for record in result)


def test_observe_mode_does_not_claim_a_block_was_executed(replay):
    result = replay([call("CONTAIN")], mode="observe")
    assert result[0]["gate_state"] == "WOULD_BLOCK"


def test_cert_history_never_claims_an_enterprise_gate_block(replay):
    result = replay([call("CONTAIN", anomaly=True)], domain="cert")
    assert result[0]["gate_state"] == "HISTORICAL"
