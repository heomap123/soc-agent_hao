"""Regression tests for faults found when soc-agent first ran against the real lab (2027-01-01)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

import orch.app as orch_app
import soc_agent_cli
from agent.llm_client import LLMOutputTruncatedError, OllamaLLMClient, salvage_truncated_json
from agent.context_budget import CUT_MARK, MAX_TOOL_CHARS_PER_ROUND, share_budget, shrink_log_table
from agent.loop import CONCLUDE_NOW, run_agent_investigation, run_cf2_baseline, run_paired_cf3_cf4
from collectors.alert_reader import ALERT_INDEX_PATTERN, AlertReader
from collectors.es_client import InMemoryESClient, create_es_client
from graph.candidates import generate_candidate_links
from orch.app import TicketCreateRequest, create_orch_app
from orch.investigate import TicketClient, group_incidents, parse_since, run_investigations
from orch.soar_mock import SOAROrchestrator
from tools.core_tools import get_logon_sessions
from tools.registry import ToolRegistry
from tools.sandbox import ToolSandbox

BASE = datetime(2027, 1, 1, 8, 0, tzinfo=timezone.utc)
CLAIM = {
    "claim_id": "C-001",
    "evidence": [{"index": "winlogbeat-8.19.0", "log_id": "L01", "quotes": {"process.name": "powershell.exe"}}],
    "fields": {"process.name": "powershell.exe"},
    "type": "fact",
    "subtype": "process_execution",
    "text": "powershell.exe ran, with a tricky \"}],\" inside",
}


# --------------------------------------------------------------------------- cut-off LLM answers
class FakeLlamaServer:
    """Returns as much of `answer` as max_tokens allows (1 token = 4 characters)."""

    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.limits: list[int] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        limit = json.loads(request.content)["max_tokens"]
        self.limits.append(limit)
        text = self.answer[: limit * 4]
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {"content": text},
                        "finish_reason": "length" if len(text) < len(self.answer) else "stop",
                    }
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": len(text) // 4},
            },
        )


def _client(tmp_path: Path, server: Any, monkeypatch: pytest.MonkeyPatch, **kwargs: Any) -> OllamaLLMClient:
    for role in ("AGENT", "VERIFIER", "TRIAGE"):
        monkeypatch.setenv(f"API_{role}_BASE_URL", "http://127.0.0.1:1/v1")
    return OllamaLLMClient(
        mock_mode=False, llm_profile="api", log_dir=tmp_path, transport=httpx.MockTransport(server), **kwargs
    )


def _log(tmp_path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in (tmp_path / "llm_calls.jsonl").read_text(encoding="utf-8").splitlines()]


def _answer(n_claims: int) -> str:
    claims = [{**CLAIM, "claim_id": f"C-{i:03d}"} for i in range(1, n_claims + 1)]
    return json.dumps({"status": "final", "claims": claims, "summary": "done"})


def test_answer_that_fits_is_requested_once_with_the_configured_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = FakeLlamaServer(_answer(2))
    out = _client(tmp_path, server, monkeypatch).chat(messages=[{"role": "user", "content": "x"}])
    assert server.limits == [1536]
    assert len(out["claims"]) == 2 and "output_truncated" not in out
    assert [r["status"] for r in _log(tmp_path)] == ["ok"]


def test_cut_off_answer_is_asked_again_with_a_higher_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = FakeLlamaServer(_answer(26))
    assert 1536 * 4 < len(server.answer) <= 3072 * 4
    out = _client(tmp_path, server, monkeypatch).chat(messages=[{"role": "user", "content": "x"}])
    assert server.limits == [1536, 3072]
    assert len(out["claims"]) == 26 and "output_truncated" not in out
    assert [(r["status"], r["num_predict"]) for r in _log(tmp_path)] == [("truncated", 1536), ("ok", 3072)]


def test_answer_that_never_fits_keeps_only_complete_claims_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LLM_TRUNCATION_RETRIES", "0")
    server = FakeLlamaServer(_answer(60))
    out = _client(tmp_path, server, monkeypatch).chat(messages=[{"role": "user", "content": "x"}])
    assert out["output_truncated"] is True
    assert 0 < len(out["claims"]) < 60
    assert all(c["text"] == CLAIM["text"] for c in out["claims"])
    assert "summary" not in out


def test_retry_respects_context_window_and_http_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    llm = _client(tmp_path, FakeLlamaServer("{}"), monkeypatch, timeout_sec=600)
    assert llm._next_num_predict(1536, 3000, 16384, 237.0) == 3072
    assert llm._next_num_predict(3072, 3000, 16384, 480.0) is None  # the next try would time out
    assert llm._next_num_predict(1536, 14000, 16384, 10.0) == 2320  # what is left of the window
    assert llm._next_num_predict(1536, 15500, 16384, 10.0) is None


def test_cut_off_verifier_answer_becomes_uncertain_never_a_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    answer = json.dumps({"label": "supported", "confidence_level": "high", "reason": "x" * 50_000})
    out = _client(tmp_path, FakeLlamaServer(answer), monkeypatch).chat(
        messages=[{"role": "user", "content": "x"}], role="verifier"
    )
    assert out["label"] == "uncertain"


def test_invalid_json_that_was_not_cut_off_still_fails_and_is_logged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": "{oops"}, "finish_reason": "stop"}]})

    with pytest.raises(json.JSONDecodeError):
        _client(tmp_path, broken, monkeypatch).chat(messages=[{"role": "user", "content": "x"}])
    assert _log(tmp_path)[0]["error_type"] == "JSONDecodeError"


def test_salvage_never_invents_data_at_any_cut_position() -> None:
    full = {"status": "final", "claims": [CLAIM, {**CLAIM, "claim_id": "C-002"}], "n": 12, "summary": "a\\\"b"}
    text = json.dumps(full)
    for cut in range(len(text)):
        part = salvage_truncated_json(text[:cut])
        if part is None:
            continue
        for key, value in part.items():
            assert value == full[key] or (key == "claims" and value == full["claims"][: len(value)]), cut
    assert salvage_truncated_json("no json") is None


def test_unusable_cut_off_answer_raises_a_clear_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_TRUNCATION_RETRIES", "0")
    with pytest.raises(LLMOutputTruncatedError, match="cut off"):
        _client(tmp_path, FakeLlamaServer('{"summary": "' + "x" * 20_000), monkeypatch).chat(
            messages=[{"role": "user", "content": "x"}]
        )


def test_cf2_baseline_survives_the_overlong_answer_that_stopped_the_lab_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LLM_TRUNCATION_RETRIES", "0")
    es = create_es_client(mock_mode=True)
    llm = _client(tmp_path, FakeLlamaServer(_answer(60)), monkeypatch)
    out = run_cf2_baseline(AlertReader(es).read_alerts(), [es.get("winlogbeat-*", "log-a1-proc")], llm)
    assert out["claims"] and {"error": "output_truncated"} in out["schema_errors"]


# --------------------------------------------------------------------------- logs larger than the context
def _big_log(i: int, **extra: Any) -> dict[str, Any]:
    return {
        "_index": "winlogbeat-8.19.0",
        "_id": f"big-{i:03d}",
        "_source": {
            "@timestamp": (BASE + timedelta(seconds=i)).isoformat(),
            "event.code": "1",
            "host.name": "ws01",
            "process.name": "powershell.exe",
            "process.command_line": "powershell -enc " + "QUJD" * 1500,
            **extra,
        },
    }


QUERY = {
    "tool": "query_logs_by_entity",
    "params": {
        "entity_type": "host",
        "value": "ws01",
        "start_utc": BASE.isoformat(),
        "end_utc": (BASE + timedelta(hours=1)).isoformat(),
    },
}


class ScriptedLLM:
    """Plays back answers and records what it was sent. Exceptions in the script are raised."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.calls: list[dict[str, Any]] = []

    def chat(self, **kwargs: Any) -> dict[str, Any]:
        kwargs["messages"] = [dict(m) for m in kwargs["messages"]]
        self.calls.append(kwargs)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        return dict(answer)


def _overflow() -> httpx.HTTPStatusError:
    body = {"error": {"code": 400, "type": "exceed_context_size_error", "n_prompt_tokens": 24360, "n_ctx": 16384}}
    request = httpx.Request("POST", "http://127.0.0.1:1")
    return httpx.HTTPStatusError("400", request=request, response=httpx.Response(400, json=body, request=request))


def _investigate(llm: Any, *, max_rounds: int = 4) -> tuple[dict[str, Any], ToolSandbox]:
    es = InMemoryESClient([_alert_doc(1, minutes=0, rule="R2", host="ws01"), *[_big_log(i) for i in range(50)]])
    box = ToolSandbox()
    out = run_agent_investigation(
        AlertReader(es).read_alerts(), [], llm, ToolRegistry(es, sandbox=box), max_rounds=max_rounds
    )
    return out, box


def test_tables_that_fit_are_untouched_and_large_ones_are_cut_openly() -> None:
    row = "L{:02d}\t2027\t" + "A" * 390
    table = "\n".join(["log_id\t@timestamp\tprocess.command_line", *[row.format(i) for i in range(1, 41)], "NOTE: end"])
    same = shrink_log_table(table, len(table))
    assert same.text == table and not same.rows_dropped and not same.shortened
    result = shrink_log_table(table, 2500)
    small, visible = result.text, result.visible_ids
    assert next(iter(result.shortened["L01"].values())) == "A" * 390
    assert len(small) <= 2500 and visible and "L01" in visible and "L40" not in visible
    assert f"{40 - len(visible)} later rows are not shown" in small and CUT_MARK in small
    assert small.startswith("log_id\t") and small.endswith("NOTE: end")


def test_very_long_values_are_shortened_even_when_there_is_room() -> None:
    long = "powershell -enc " + "QUJD" * 300
    table = f"log_id\tprocess.command_line\nL01\t{long}\nL02\tshort\nNOTE: end"
    out = shrink_log_table(table, 100_000)
    assert len(out.text) < 600 and not out.rows_dropped and out.visible_ids == {"L01", "L02"}
    assert set(out.shortened["L01"].values()) == {long} and "L02" not in out.shortened
    assert shrink_log_table("(no matching log rows)", 10).text == "(no matching log rows)"


def test_share_budget_favours_small_blocks_and_never_overspends() -> None:
    assert share_budget([100, 9000, 9000], 8100) == [100, 4000, 4000]
    assert share_budget([10, 20], 8000) == [10, 20]
    assert share_budget([], 100) == []


def test_huge_query_results_are_bounded_and_hidden_logs_cannot_be_cited() -> None:
    llm = ScriptedLLM(
        {"status": "tool_call", "tool_calls": [QUERY, {**QUERY, "params": {**QUERY["params"], "limit": 49}}]},
        {"status": "final", "claims": [], "summary": "ok"},
    )
    out, box = _investigate(llm)
    sent = llm.calls[1]["messages"][-1]["content"]
    assert len(sent) < MAX_TOOL_CHARS_PER_ROUND + 1500
    assert "later rows are not shown" in sent
    assert "big-049" not in out["seen_log_ids"] and "big-000" in out["seen_log_ids"]
    for alias, real in box.alias_to_real.items():
        assert real in box.seen_log_ids
        assert any(alias in m["content"] for m in llm.calls[1]["messages"]), alias


def test_miscopied_index_name_does_not_reject_a_correct_claim_but_fakes_still_fail() -> None:
    real_index = ".ds-winlogbeat-8.19.26-2026.12.19-000001"
    docs = [_alert_doc(1, minutes=0, rule="R2", host="ws01")]
    docs[0]["_source"]["kibana.alert.ancestors"] = [{"index": real_index, "id": "big-000"}]
    docs += [{**_big_log(i), "_index": real_index} for i in range(3)]
    es = InMemoryESClient(docs)

    def claim(cid: str, log_id: str, name: str = "powershell.exe") -> dict[str, Any]:
        return {
            **CLAIM,
            "claim_id": cid,
            "evidence": [{"index": real_index[1:], "log_id": log_id, "quotes": {"process.name": name}}],
            "fields": {"process.name": name},
        }

    llm = ScriptedLLM(
        {"status": "final", "claims": [claim("OK", "L01"), claim("FAKE", "L77"), claim("LIE", "L01", "evil.exe")]},
        {"status": "final", "revisions": {}},
        {"priority": "high", "summary": "s", "recommended_actions": []},
    )
    out = run_paired_cf3_cf4(
        AlertReader(es).read_alerts(), [], es, llm, ToolRegistry(es, sandbox=ToolSandbox()), include_cf3_report=False
    )
    got = {rec["claim"].claim_id: (rec["verification"]["label"], rec["status"]) for rec in out["cf4"]["records"]}
    assert got["OK"] == ("supported", "accepted")
    assert got["FAKE"][1] == got["LIE"][1] == "withdrawn"
    assert out["cf4"]["claims"][0].evidence[0].index == real_index


def test_quoting_a_cell_we_shortened_is_verified_against_the_full_value() -> None:
    def claim(cid: str, log_id: str, command: str) -> dict[str, Any]:
        return {
            **CLAIM,
            "claim_id": cid,
            "evidence": [{"index": "x", "log_id": log_id, "quotes": {"process.command_line": command}}],
            "fields": {"process.command_line": command},
        }

    es = InMemoryESClient([_alert_doc(1, minutes=0, rule="R2", host="ws01"), *[_big_log(i) for i in range(50)]])

    class CopyingLLM(ScriptedLLM):
        """Copies the shortened command line out of the prompt, as Qwen did in the lab."""

        def chat(self, **kwargs: Any) -> dict[str, Any]:
            if len(self.calls) == 1:
                row = next(x for x in kwargs["messages"][-1]["content"].split("\n") if x.startswith("L01\t"))
                shown = next(c for c in row.split("\t") if c.endswith(CUT_MARK))
                fake = shown.replace("QUJD", "EVIL", 1)
                self.answers.insert(
                    0, {"status": "final", "claims": [claim("COPY", "L01", shown), claim("FAKE", "L01", fake)]}
                )
            return super().chat(**kwargs)

    llm = CopyingLLM(
        {"status": "tool_call", "tool_calls": [QUERY]},
        {"status": "final", "revisions": {}},
        {"priority": "high", "summary": "s", "recommended_actions": []},
    )
    out = run_paired_cf3_cf4(
        AlertReader(es).read_alerts(), [], es, llm, ToolRegistry(es, sandbox=ToolSandbox()), include_cf3_report=False
    )
    got = {rec["claim"].claim_id: rec["status"] for rec in out["cf4"]["records"]}
    assert got == {"COPY": "accepted", "FAKE": "withdrawn"}


def test_overflow_drops_unread_results_and_concludes() -> None:
    from agent.llm_client import _as_context_overflow

    llm = ScriptedLLM(
        {"status": "tool_call", "tool_calls": [QUERY]},
        _as_context_overflow(_overflow()),
        {"status": "final", "claims": [], "summary": "from seed evidence"},
    )
    out, box = _investigate(llm)
    assert out["status"] == "completed" and out["summary"] == "from seed evidence"
    assert [e["error"] for e in out["schema_errors"]] == ["context_overflow"]
    assert not box.seen_log_ids
    last = llm.calls[-1]
    assert CONCLUDE_NOW in last["messages"][-1]["content"] and "QUJD" not in last["messages"][-1]["content"]
    assert "tool_calls" not in json.dumps(last["json_schema"])


def test_last_round_asks_for_a_conclusion_instead_of_more_queries() -> None:
    llm = ScriptedLLM({"status": "tool_call", "tool_calls": [QUERY]})
    out, _ = _investigate(llm, max_rounds=3)
    assert out["status"] == "inconclusive" and len(llm.calls) == 3
    assert [CONCLUDE_NOW in c["messages"][-1]["content"] for c in llm.calls] == [False, False, True]


def test_oversized_evidence_makes_the_verifier_uncertain_and_the_agent_error_specific(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    llm = _client(tmp_path, lambda _: _overflow().response, monkeypatch)
    assert llm.chat(messages=[{"role": "user", "content": "x"}], role="verifier")["label"] == "uncertain"
    with pytest.raises(httpx.HTTPStatusError, match="24360 tokens exceeds the 16384-token"):
        llm.chat(messages=[{"role": "user", "content": "x"}], role="agent")


def test_logon_tool_returns_recent_sessions_oldest_first() -> None:
    docs = [_big_log(i, **{"event.category": "authentication", "user.name": "alice"}) for i in range(80)]
    rows = get_logon_sessions(InMemoryESClient(docs), user="alice", limit=50)
    assert [r["log_id"] for r in rows] == [f"big-{i:03d}" for i in range(30, 80)]


# --------------------------------------------------------------------------- alert reader
def _alert_doc(i: int, *, minutes: float, rule: str = "R7", host: str = "net01", **extra: Any) -> dict[str, Any]:
    return {
        "_index": ".alerts-security.alerts-default",
        "_id": f"a{i:04d}",
        "_source": {
            "@timestamp": (BASE + timedelta(minutes=minutes)).isoformat(),
            "kibana.alert.uuid": f"a{i:04d}",
            "kibana.alert.rule.name": rule,
            "kibana.alert.rule.type": "query",
            "host.name": host,
            **extra,
        },
    }


def test_reader_returns_the_newest_alerts_oldest_first() -> None:
    es = InMemoryESClient([_alert_doc(i, minutes=i) for i in range(593)])
    ids = [a.alert_id for a in AlertReader(es).read_alerts(size=100)]
    assert ids == [f"a{i:04d}" for i in range(493, 593)]


def test_reader_time_window_and_open_only() -> None:
    docs = [_alert_doc(i, minutes=i) for i in range(10)]
    docs[7]["_source"]["kibana.alert.workflow_status"] = "closed"
    got = AlertReader(InMemoryESClient(docs)).read_alerts(
        since_utc=BASE + timedelta(minutes=5), until_utc=BASE + timedelta(minutes=8), open_only=True
    )
    assert [a.alert_id for a in got] == ["a0005", "a0006", "a0008"]


def test_reader_keeps_sample_alert_order_used_by_earlier_measurements() -> None:
    es = create_es_client(mock_mode=True)
    old_query = es.search(
        index=ALERT_INDEX_PATTERN, query={"match_all": {}}, size=100, sort=[{"@timestamp": {"order": "asc"}}]
    )
    assert [a.alert_id for a in AlertReader(es).read_alerts()] == [h["_id"] for h in old_query["hits"]["hits"]]


# --------------------------------------------------------------------------- approval history and K4
BLOCK = {"action_id": "ACT-001", "type": "block_ip", "tier": 2, "target": "10.10.40.10"}
ISOLATE_SRV01 = {"action_id": "ACT-002", "type": "isolate_host", "tier": 3, "target": "srv01"}


@pytest.fixture
def ui() -> TestClient:
    client = TestClient(create_orch_app(db_path=":memory:", soar_mock_mode=True))
    client.post("/api/tickets", json={"ticket_id": "T1", "proposed_actions": [BLOCK, ISOLATE_SRV01]})
    return client


def _do(ui: TestClient, action: str, verb: str, who: str = "alice") -> httpx.Response:
    return ui.post(f"/api/tickets/T1/actions/{action}/{verb}", json={"approver": who})


def _actions(ui: TestClient) -> dict[str, dict[str, Any]]:
    return {a["action_id"]: a for a in ui.get("/api/tickets/T1").json()["actions"]}


def test_resending_a_ticket_keeps_approval_history(ui: TestClient) -> None:
    assert _do(ui, "ACT-001", "approve").status_code == 200
    new = {"action_id": "ACT-001", "type": "disable_user", "tier": 3, "target": "j.doe"}
    ui.post("/api/tickets", json={"ticket_id": "T1", "proposed_actions": [new, {**BLOCK, "action_id": "ACT-009"}]})
    acts = _actions(ui)
    assert acts["ACT-001"]["status"] == "executed" and acts["ACT-001"]["type"] == "block_ip"
    assert len(acts["ACT-001"]["execution_log"]) == 1
    assert acts["ACT-001-2"]["type"] == "disable_user" and acts["ACT-001-2"]["status"] == "pending_analyst"
    assert "ACT-009" not in acts  # the same action, already handled


def test_duplicate_action_ids_in_one_ticket_are_all_kept(ui: TestClient) -> None:
    ui.post(
        "/api/tickets",
        json={"ticket_id": "T2", "proposed_actions": [BLOCK, {**BLOCK, "target": "10.10.40.11"}]},
    )
    assert [a["target"] for a in ui.get("/api/tickets/T2").json()["actions"]] == ["10.10.40.10", "10.10.40.11"]


def test_demo_reload_starts_clean() -> None:
    client = TestClient(create_orch_app(db_path=":memory:", mode="demo", soar_mock_mode=True))
    client.post("/api/demo/load")
    client.post("/api/tickets/DEMO-S2-LATERAL/actions/ACT-S2-BLK/approve", json={"approver": "alice"})
    client.post("/api/demo/load")
    acts = client.get("/api/tickets/DEMO-S2-LATERAL").json()["actions"]
    assert {a["status"] for a in acts} == {"pending_analyst"}


def test_rollback_of_an_action_that_never_ran_is_refused(ui: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(orch_app, "rollback_soar_action", lambda *a, **k: pytest.fail("must not run"))
    assert _do(ui, "ACT-001", "rollback").status_code == 409
    assert _do(ui, "ACT-002", "approve", "alice").json()["status"] == "awaiting_second_approval"
    assert _do(ui, "ACT-002", "rollback").status_code == 409


def test_running_again_after_rollback_needs_two_new_approvals(ui: TestClient) -> None:
    _do(ui, "ACT-002", "approve", "alice")
    assert _do(ui, "ACT-002", "approve", "bob").json()["status"] == "executed"
    assert _do(ui, "ACT-002", "approve", "alice").status_code == 409  # cannot run twice
    assert _do(ui, "ACT-002", "rollback").json()["status"] == "rolled_back"
    assert _do(ui, "ACT-002", "approve", "alice").json()["status"] == "awaiting_second_approval"
    assert "alice, bob" in json.dumps(_actions(ui)["ACT-002"]["execution_log"])


def test_failed_execution_is_recorded_and_can_be_rolled_back(
    ui: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def lost_connection(*_: Any, **__: Any) -> dict[str, Any]:
        raise RuntimeError("connection lost after the change was made")

    monkeypatch.setattr(orch_app, "execute_soar_action", lost_connection)
    resp = _do(ui, "ACT-001", "approve")
    assert resp.status_code == 502 and "connection lost" in resp.json()["detail"]
    assert _actions(ui)["ACT-001"]["status"] == "execution_failed"
    assert "Execution Failed" in ui.get("/?ticket_id=T1").text

    real_rollback = orch_app.rollback_soar_action
    monkeypatch.setattr(orch_app, "rollback_soar_action", lost_connection)
    assert _do(ui, "ACT-001", "rollback").status_code == 502
    monkeypatch.setattr(orch_app, "rollback_soar_action", real_rollback)
    assert _do(ui, "ACT-001", "rollback").json()["status"] == "rolled_back"


def test_smoke_check_finds_the_soar_class_it_imports() -> None:
    report = soc_agent_cli.run_doctor(check_soar=True)
    assert report["probes"]["soar"] == {"protected_ip_blocked_as_expected": True}
    assert SOAROrchestrator(mock_mode=True).execute_action(BLOCK)["status"] == "executed"


# --------------------------------------------------------------------------- investigate
def test_day_to_day_triage_skips_only_the_cf3_report() -> None:
    es = create_es_client(mock_mode=True)
    alerts = AlertReader(es).read_alerts()[:2]
    links = generate_candidate_links(alerts)
    roles: list[str] = []
    with OllamaLLMClient(mock_mode=True) as llm:
        chat = llm.chat
        llm.chat = lambda **kw: roles.append(kw["role"]) or chat(**kw)  # type: ignore[method-assign]
        for include in (True, False):
            roles.clear()
            out = run_paired_cf3_cf4(
                alerts, links, es, llm, ToolRegistry(es, sandbox=ToolSandbox()), include_cf3_report=include
            )
            assert roles.count("triage") == (2 if include else 1)
            assert (out["cf3"]["report"] is not None) is include
            assert out["cf4"]["report"]["verify_enabled"] is True


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("90m", BASE - timedelta(minutes=90)),
        ("2d", BASE - timedelta(days=2)),
        ("2027-01-01T07:00:00Z", BASE - timedelta(hours=1)),
        ("2027-01-01T14:00:00+07:00", BASE - timedelta(hours=1)),
    ],
)
def test_parse_since(text: str, expected: datetime) -> None:
    assert parse_since(text, now=BASE) == expected


def test_parse_since_rejects_nonsense() -> None:
    with pytest.raises(ValueError, match="Invalid time"):
        parse_since("yesterday")


def test_repeated_lone_alerts_become_one_incident_with_a_stable_id() -> None:
    docs = [_alert_doc(i, minutes=i * 0.1, **{"user.name": "svc", "process.name": "p.exe"}) for i in range(12)]
    docs.append(_alert_doc(99, minutes=1, rule="R5", host="ws01"))
    alerts = AlertReader(InMemoryESClient(docs)).read_alerts()
    incidents = group_incidents(alerts)
    repeat = next(i for i in incidents if i.total_alerts == 12)
    assert len(incidents) == 2
    assert [a.alert_id for a in repeat.alerts] == ["a0000", "a0011"] and repeat.repeats_folded == 10
    later = group_incidents(alerts[3:])
    assert repeat.incident_id in {i.incident_id for i in later}


def test_sample_attack_chains_are_separated_and_alerts_never_vanish_silently() -> None:
    alerts = AlertReader(create_es_client(mock_mode=True)).read_alerts()
    incidents = group_incidents(alerts)
    assert sorted(sorted(a.alert_id for a in i.alerts) for i in incidents) == [
        ["ALT-S2-A1", "ALT-S2-A2", "ALT-S2-A3"],
        ["ALT-S2-B1", "ALT-S2-B2", "ALT-S2-B3"],
    ]
    for inc in group_incidents(alerts, max_alerts=2):
        assert len(inc.alerts) + inc.repeats_folded + inc.over_cap == inc.total_alerts == 3
        assert inc.over_cap == 1


def _orch_transport(app: Any) -> httpx.MockTransport:
    server = TestClient(app)

    def handle(request: httpx.Request) -> httpx.Response:
        resp = server.request(request.method, request.url.path, content=request.content, headers=request.headers)
        return httpx.Response(resp.status_code, content=resp.content, headers={"content-type": "application/json"})

    return httpx.MockTransport(handle)


def test_investigation_reaches_orch01_and_is_not_repeated(tmp_path: Path) -> None:
    app = create_orch_app(db_path=":memory:", soar_mock_mode=True)
    tickets = TicketClient("http://orch01.test:8000", transport=_orch_transport(app))
    es = create_es_client(mock_mode=True)
    incidents = group_incidents(AlertReader(es).read_alerts())
    with OllamaLLMClient(mock_mode=True, log_dir=tmp_path) as llm:
        kw: dict[str, Any] = dict(
            es_client=es, llm_client=llm, out_dir=tmp_path, mock_data=True, tickets=tickets, log=lambda _: None
        )
        assert run_investigations(incidents, **kw) == {"done": 2, "skipped": 0, "failed": 0}
        assert run_investigations(incidents, **kw) == {"done": 0, "skipped": 2, "failed": 0}
    stored = app.state.store.list_tickets()
    assert {t["ticket_id"] for t in stored} == {i.incident_id for i in incidents}
    assert all("[MOCK DATA] [MOCK LLM]" in t["summary"] for t in stored)
    # The mock model cites a log that does not exist, so nothing is verified: never report that as clean
    assert all(t["summary"].startswith("[NEEDS ANALYST REVIEW]") and t["priority"] != "low" for t in stored)
    assert all((tmp_path / f"{i.incident_id}.json").is_file() for i in incidents)
    assert incidents[0].incident_id in TestClient(app).get("/").text


def test_one_failing_incident_does_not_stop_the_others_and_results_are_saved(tmp_path: Path) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404 if request.method == "GET" else 500)

    es = create_es_client(mock_mode=True)
    incidents = group_incidents(AlertReader(es).read_alerts())
    messages: list[str] = []
    with OllamaLLMClient(mock_mode=True, log_dir=tmp_path) as llm:
        counts = run_investigations(
            incidents,
            es_client=es,
            llm_client=llm,
            out_dir=tmp_path,
            mock_data=True,
            tickets=TicketClient("http://orch01.test", transport=httpx.MockTransport(refuse)),
            log=messages.append,
        )
    assert counts == {"done": 0, "skipped": 0, "failed": 2}
    assert sum("FAILED" in m for m in messages) == 2
    assert len(list(tmp_path.glob("INC-*.json"))) == 2


def test_cli_dry_run_offline_and_bad_address(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert soc_agent_cli.main(["investigate", "--mock", "--dry-run", "--out-dir", str(tmp_path)]) == 0
    assert "SAMPLE DATA" in capsys.readouterr().out and not list(tmp_path.iterdir())
    assert soc_agent_cli.main(["investigate", "--mock", "--push", "orch01:8000"]) == 2
    with pytest.raises(SystemExit):
        soc_agent_cli.main(["investigate", "--mock", "--max-alerts", "0"])


def test_ticket_with_unverified_action_target_cannot_bypass_policy(ui: TestClient) -> None:
    TicketCreateRequest.model_validate({"ticket_id": "x"})
    bad = {"action_id": "A", "type": "block_ip", "tier": 2, "target": "10.10.30.20"}
    ui.post("/api/tickets", json={"ticket_id": "T1", "proposed_actions": [bad]})
    assert _do(ui, "A", "approve").status_code == 403
    assert _actions(ui)["A"]["status"] == "pending_analyst"
