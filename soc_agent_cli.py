"""Unified Zero-Friction CLI entrypoint (`soc-agent`) for Demo, UI, Eval, and Doctor checks."""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

from config.loader import PROJECT_ROOT, load_dotenv, load_settings
from eval.harness import compute_config_hash, compute_prompt_bundle_hash, get_git_metadata
from graph.enrich import load_assets_config
from orch.app import TicketCreateRequest, create_orch_app
from orch.demo_pack import build_demo_tickets
from orch.soar.soar_block import load_soar_policy
from orch.soar.soar_disable_user import reload_soar_user_policy


def prepare_demo_app(
    db_path: str | Path = ":memory:",
    *,
    allow_settings_write: bool = False,
    settings_sandbox_dir: str | Path | None = None,
) -> tuple[Any, list[dict[str, Any]]]:
    """Create a pre-populated offline Demo Command Center FastAPI app (S2, S7, R8)."""
    app = create_orch_app(
        db_path=db_path,
        mode="demo",
        soar_mock_mode=True,
        allow_settings_write=allow_settings_write,
        settings_sandbox_dir=settings_sandbox_dir,
    )
    loaded: list[dict[str, Any]] = []
    for payload in build_demo_tickets():
        req = TicketCreateRequest.model_validate(payload)
        loaded.append(app.state.store.upsert_ticket(req, reset_actions=True))
    return app, loaded


def run_doctor(
    *,
    mock: bool = False,
    check_es: bool = False,
    check_ollama: bool = False,
    check_soar: bool = False,
    evaluate_logs: str | None = None,
) -> dict[str, Any]:
    """Inspect Python runtime, YAML configs, .env flags, and smoke-test readiness."""
    from scripts.smoke_live_check import (
        _run_live_probes,
        evaluate_smoke_thresholds,
        extract_metrics_from_log_file,
    )

    load_dotenv(override=False)
    cfg = load_settings()
    assets_cfg = load_assets_config()
    soar_net_cfg = load_soar_policy()
    soar_user_cfg = reload_soar_user_policy()
    git_meta = get_git_metadata(PROJECT_ROOT)

    required_files = {
        "settings.yaml": (PROJECT_ROOT / "config" / "settings.yaml").is_file(),
        "assets.yaml": Path(assets_cfg["path"]).is_file(),
        "soar_policy.yaml": Path(soar_net_cfg["path"]).is_file(),
        "attack_offline.json": (PROJECT_ROOT / "config" / "attack_offline.json").is_file(),
        "playbooks.yaml": (PROJECT_ROOT / "config" / "playbooks.yaml").is_file(),
    }

    metrics: dict[str, Any] = {}
    probes: dict[str, Any] = {}
    mode = "config_only"

    if mock:
        mode = "mock"
        metrics = {
            "repair_real_id_leaks": 0,
            "s7_tsv_column_shifts": 0,
            "k4_violations": 0,
            "soar_rollback_ok": True,
        }
        probes["mock_status"] = "VERIFIED_MOCK"
    elif evaluate_logs:
        mode = "evaluate_logs"
        metrics = extract_metrics_from_log_file(evaluate_logs)
    elif check_es or check_ollama or check_soar:
        mode = "live_probes"
        live_out = _run_live_probes(
            check_es=check_es,
            check_ollama=check_ollama,
            check_soar=check_soar,
        )
        probes = live_out["probes"]
        metrics = live_out["metrics"]

    evaluation = evaluate_smoke_thresholds(metrics)
    all_configs_ok = all(required_files.values())
    status = "ok"
    if not all_configs_ok or evaluation["overall_status"] == "FAIL":
        status = "fail"

    return {
        "status": status,
        "mode": mode,
        "python_version": sys.version.split()[0],
        "git_commit": git_meta["git_commit"],
        "git_dirty": git_meta["git_dirty"],
        "config_hash": compute_config_hash(cfg),
        "prompt_bundle_hash": compute_prompt_bundle_hash(),
        "env": {
            "dotenv_present": (PROJECT_ROOT / ".env").is_file(),
            "LLM_MOCK_MODE": os.getenv("LLM_MOCK_MODE", "true"),
            "ES_MOCK_MODE": os.getenv("ES_MOCK_MODE", "true"),
            "SOAR_MOCK_MODE": os.getenv("SOAR_MOCK_MODE", "true"),
            "LLM_PROFILE": os.getenv("LLM_PROFILE", cfg.llm_profile),
        },
        "config_files": required_files,
        "catalog_summary": {
            "assets_count": len(assets_cfg["assets"]),
            "domain_suffixes": assets_cfg["domain_suffixes"],
            "threat_intel_count": len(assets_cfg["threat_intel"]),
            "protected_infra_ips_count": len(soar_net_cfg["protected_infra_ips"]),
            "protected_accounts_count": len(soar_user_cfg["protected_accounts"]),
            "allowed_user_ou": soar_user_cfg["allowed_user_ou"],
        },
        "probes": probes,
        "smoke_evaluation": evaluation,
    }


def _cmd_demo(args: argparse.Namespace) -> int:
    import uvicorn

    db_path = args.db_path or str(PROJECT_ROOT / "logs" / "demo_tickets.db")
    app, loaded = prepare_demo_app(
        db_path=db_path,
        allow_settings_write=bool(args.allow_settings_write),
    )
    url = f"http://{args.host}:{args.port}"
    print(f"[soc-agent demo] Loaded {len(loaded)} offline scenarios: {', '.join(t['ticket_id'] for t in loaded)}")
    print(f"[soc-agent demo] Analyst Command Center running at {url} (100% offline, mock SOAR enabled)")
    print(f"[soc-agent demo] Settings Console available at {url}/settings ({'LIVE WRITE' if args.allow_settings_write else 'DEMO SANDBOX -> logs/demo_config/'})")
    print("[soc-agent demo] Tip: Use the top-bar Active Analyst switcher to test Tier 3 Dual Approval on srv01.")

    if not args.no_browser:
        def _open() -> None:
            time.sleep(1.0)
            try:
                webbrowser.open(url)
            except Exception:
                pass

        threading.Thread(target=_open, daemon=True).start()

    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    import uvicorn

    app = create_orch_app(
        db_path=args.db_path,
        mode=args.mode,
        replay_trace_path=args.replay_trace,
        soar_mock_mode=None if args.live_soar else True,
    )
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def _cmd_blind_ui(args: argparse.Namespace) -> int:
    import uvicorn
    from eval.labeling.blind_label_ui import create_blind_label_app

    app = create_blind_label_app(db_path=args.db_path)
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def _cmd_investigate(args: argparse.Namespace) -> int:
    from agent.llm_client import OllamaLLMClient
    from collectors.alert_reader import AlertReader
    from collectors.es_client import InMemoryESClient, create_es_client
    from orch.investigate import TicketClient, group_incidents, parse_since, run_investigations

    load_dotenv(override=False)
    try:
        es = create_es_client(mock_mode=True if args.mock else None)
        mock_data = isinstance(es, InMemoryESClient)
        # The offline sample alerts have fixed old dates, so a default window would hide them all.
        since_text = args.since or (None if mock_data else "60m")
        since = parse_since(since_text) if since_text else None
        until = parse_since(args.until) if args.until else None
        url = None if args.no_push else (args.push or os.getenv("ORCH_API_URL", "").strip() or None)
        tickets = TicketClient(url) if url and not args.dry_run else None
    except ValueError as exc:
        print(f"[soc-agent] {exc}", file=sys.stderr)
        return 2

    alerts = AlertReader(es).read_alerts(
        size=args.limit, since_utc=since, until_utc=until, open_only=True
    )
    print(
        f"[soc-agent] {len(alerts)} open alerts from {'SAMPLE DATA' if mock_data else 'live Elasticsearch'}"
        + (f" since {since:%Y-%m-%d %H:%M} UTC" if since else "")
    )
    if len(alerts) >= args.limit:
        print(f"[soc-agent] WARNING: reached --limit {args.limit}; older alerts in this window were not read.")
    incidents = group_incidents(alerts, max_alerts=args.max_alerts)
    for pos, inc in enumerate(incidents):
        mark = "*" if pos < args.max_incidents else " "
        print(
            f" {mark} {inc.incident_id}  alerts={inc.total_alerts} (analyse {len(inc.alerts)})  "
            f"hosts={','.join(inc.hosts) or '-'}  rules={'; '.join(inc.rules)}"
        )
    left_out = len(incidents) - args.max_incidents
    if left_out > 0:
        print(f"[soc-agent] Only the {args.max_incidents} marked * are selected; {left_out} left out (--max-incidents).")
    if args.dry_run or not incidents:
        return 0

    if tickets is not None:
        try:
            tickets.check()  # find out before spending minutes of LLM time
        except Exception as exc:
            print(f"[soc-agent] ORCH01 is not reachable at {tickets.base_url}: {exc}", file=sys.stderr)
            return 2
    with OllamaLLMClient(mock_mode=True if args.mock else None) as llm:
        counts = run_investigations(
            incidents[: args.max_incidents],
            es_client=es,
            llm_client=llm,
            out_dir=args.out_dir,
            mock_data=mock_data,
            tickets=tickets,
            force=args.force,
        )
    if tickets is not None:
        tickets.close()
    print(f"[soc-agent] done={counts['done']} skipped={counts['skipped']} failed={counts['failed']}")
    return 1 if counts["failed"] else 0


def _cmd_push(args: argparse.Namespace) -> int:
    from orch.investigate import TicketClient

    load_dotenv(override=False)
    url = args.to or os.getenv("ORCH_API_URL", "").strip()
    if not url:
        print("[soc-agent] No ORCH01 address: use --to or set ORCH_API_URL in .env", file=sys.stderr)
        return 2
    try:
        payload = json.loads(Path(args.file).read_text(encoding="utf-8"))
        client = TicketClient(url)
        client.send(payload)
    except Exception as exc:
        print(f"[soc-agent] Could not send {args.file}: {exc}", file=sys.stderr)
        return 1
    client.close()
    print(f"[soc-agent] Sent {payload['ticket_id']} to {url}")
    return 0


def _positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _cmd_eval(args: argparse.Namespace) -> int:
    from eval.harness import main as harness_main

    harness_main(args.eval_args)
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = run_doctor(
        mock=args.mock,
        check_es=args.check_es,
        check_ollama=args.check_ollama,
        check_soar=args.check_soar,
        evaluate_logs=args.evaluate_logs,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 1 if report["status"] == "fail" else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-agent",
        description="Evidence-First, Hallucination-Verified SOC Triage Agent CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Launch 1-click offline demo UI with S2, S7, and R8 tickets.")
    p_demo.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    p_demo.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000).")
    p_demo.add_argument("--no-browser", action="store_true", help="Do not open a web browser automatically.")
    p_demo.add_argument("--db-path", default=None, help="Optional SQLite DB path for demo tickets.")
    p_demo.add_argument(
        "--allow-settings-write",
        action="store_true",
        help="Allow Web Settings to write directly to real config/*.yaml & .env instead of logs/demo_config/.",
    )
    p_demo.set_defaults(func=_cmd_demo)

    p_ui = sub.add_parser("ui", help="Launch Analyst Command Center UI (Live or Replay mode).")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8000)
    p_ui.add_argument("--mode", choices=["live", "replay"], default="live")
    p_ui.add_argument("--db-path", default=str(PROJECT_ROOT / "logs" / "tickets.db"))
    p_ui.add_argument("--replay-trace", default=None)
    p_ui.add_argument("--live-soar", action="store_true", help="Respect SOAR_MOCK_MODE env instead of forcing mock.")
    p_ui.set_defaults(func=_cmd_ui)

    p_blind = sub.add_parser("blind-ui", help="Launch Blind Labeling Tool UI (port 8001).")
    p_blind.add_argument("--host", default="127.0.0.1")
    p_blind.add_argument("--port", type=int, default=8001)
    p_blind.add_argument("--db-path", default=str(PROJECT_ROOT / "logs" / "labeling.db"))
    p_blind.set_defaults(func=_cmd_blind_ui)

    p_inv = sub.add_parser(
        "investigate", help="Read new SIEM alerts, investigate them and send tickets to ORCH01."
    )
    p_inv.add_argument("--since", default=None, help="90m, 6h, 2d or ISO-8601 time (default: 60m).")
    p_inv.add_argument("--until", default=None, help="End of the window, same formats (default: now).")
    p_inv.add_argument("--limit", type=_positive_int, default=200, help="Newest alerts to read (default: 200).")
    p_inv.add_argument("--max-alerts", type=_positive_int, default=8, help="Alerts analysed per incident (default: 8).")
    p_inv.add_argument("--max-incidents", type=_positive_int, default=3, help="Incidents per run (default: 3).")
    p_inv.add_argument("--dry-run", action="store_true", help="Only list incidents; no LLM call, nothing sent.")
    p_inv.add_argument("--push", default=None, help="ORCH01 address (default: ORCH_API_URL from .env).")
    p_inv.add_argument("--no-push", action="store_true", help="Save tickets locally only.")
    p_inv.add_argument("--force", action="store_true", help="Investigate incidents already on ORCH01 again.")
    p_inv.add_argument("--mock", action="store_true", help="Sample alerts and mock LLM (offline).")
    p_inv.add_argument("--out-dir", default=str(PROJECT_ROOT / "logs" / "investigations"))
    p_inv.set_defaults(func=_cmd_investigate)

    p_push = sub.add_parser("push", help="Send a saved ticket JSON file to ORCH01 again.")
    p_push.add_argument("file")
    p_push.add_argument("--to", default=None, help="ORCH01 address (default: ORCH_API_URL from .env).")
    p_push.set_defaults(func=_cmd_push)

    p_eval = sub.add_parser("eval", help="Run CF1-CF4 evaluation harness (forwards args to eval.harness).")
    p_eval.add_argument("eval_args", nargs=argparse.REMAINDER)
    p_eval.set_defaults(func=_cmd_eval)

    p_doc = sub.add_parser("doctor", help="Check runtime, YAML configs, .env flags, and smoke-test readiness.")
    p_doc.add_argument("--mock", action="store_true", help="Run 100%% offline mock self-check.")
    p_doc.add_argument("--check-es", action="store_true", help="Probe live Elasticsearch connection.")
    p_doc.add_argument("--check-ollama", action="store_true", help="Probe live Ollama benchmark.")
    p_doc.add_argument("--check-soar", action="store_true", help="Verify SOAR K4 safety guardrails.")
    p_doc.add_argument("--evaluate-logs", default=None, help="Evaluate llm_calls.jsonl or metrics JSON.")
    p_doc.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
