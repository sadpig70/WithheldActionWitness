#!/usr/bin/env python3
"""WithheldActionWitness: deterministic witness for justified non-release."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


VERDICTS = ("justified", "thin", "breach")
RISK_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


EXAMPLES: dict[str, dict[str, Any]] = {
    "justified": {
        "case_id": "WA-001",
        "withheld": True,
        "action": "robot-os-release",
        "obligation": {
            "duty_exists": True,
            "deadline_passed": False,
            "evidence": ["release-duty-2026-06"],
        },
        "exposure": {
            "level": "critical",
            "quarantine_required": True,
            "evidence": ["pqc-component-exposure", "field-incident-cluster"],
        },
        "rollback": {
            "plan_exists": False,
            "tested": False,
            "evidence": ["rollback-gap-assessment"],
        },
        "authority": {
            "hold_authorized": True,
            "approval_missing": False,
            "evidence": ["release-board-hold"],
        },
    },
    "thin": {
        "case_id": "WA-002",
        "withheld": True,
        "action": "manufacturing-firmware-release",
        "obligation": {
            "duty_exists": True,
            "deadline_passed": False,
            "evidence": ["supplier-duty-ticket"],
        },
        "exposure": {
            "level": "high",
            "quarantine_required": False,
            "evidence": ["component-warning"],
        },
        "rollback": {
            "plan_exists": True,
            "tested": False,
            "evidence": [],
        },
        "authority": {
            "hold_authorized": False,
            "approval_missing": True,
            "evidence": [],
        },
    },
    "breach": {
        "case_id": "WA-003",
        "withheld": True,
        "action": "ai-deployment-release",
        "obligation": {
            "duty_exists": True,
            "deadline_passed": True,
            "evidence": [],
        },
        "exposure": {
            "level": "low",
            "quarantine_required": False,
            "evidence": [],
        },
        "rollback": {
            "plan_exists": True,
            "tested": True,
            "evidence": ["rollback-test-pass"],
        },
        "authority": {
            "hold_authorized": False,
            "approval_missing": True,
            "evidence": [],
        },
    },
}


def _as_bool(value: Any) -> bool:
    return bool(value) if value is not None else False


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def normalize_packet(packet: dict[str, Any]) -> dict[str, Any]:
    """Return a packet with conservative defaults for omitted optional fields."""
    normalized = copy.deepcopy(packet)
    normalized.setdefault("case_id", "unknown")
    normalized.setdefault("action", "unknown")
    normalized["withheld"] = _as_bool(normalized.get("withheld"))

    obligation = normalized.setdefault("obligation", {})
    obligation["duty_exists"] = _as_bool(obligation.get("duty_exists"))
    obligation["deadline_passed"] = _as_bool(obligation.get("deadline_passed"))
    obligation["evidence"] = _list(obligation.get("evidence"))

    exposure = normalized.setdefault("exposure", {})
    exposure["level"] = str(exposure.get("level", "low")).lower()
    if exposure["level"] not in RISK_RANK:
        exposure["level"] = "low"
    exposure["quarantine_required"] = _as_bool(exposure.get("quarantine_required"))
    exposure["evidence"] = _list(exposure.get("evidence"))

    rollback = normalized.setdefault("rollback", {})
    rollback["plan_exists"] = _as_bool(rollback.get("plan_exists"))
    rollback["tested"] = _as_bool(rollback.get("tested"))
    rollback["evidence"] = _list(rollback.get("evidence"))

    authority = normalized.setdefault("authority", {})
    authority["hold_authorized"] = _as_bool(authority.get("hold_authorized"))
    authority["approval_missing"] = _as_bool(authority.get("approval_missing"))
    authority["evidence"] = _list(authority.get("evidence"))
    return normalized


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def commitments(packet: dict[str, Any], verdict: dict[str, Any]) -> dict[str, str]:
    input_blob = canonical_json(packet)
    verdict_blob = canonical_json({k: v for k, v in verdict.items() if k != "commitments"})
    return {
        "input_sha256": sha256_text(input_blob),
        "verdict_sha256": sha256_text(verdict_blob),
        "combined_sha256": sha256_text(input_blob + verdict_blob),
    }


def evaluate(packet: dict[str, Any]) -> dict[str, Any]:
    packet = normalize_packet(packet)
    obligation = packet["obligation"]
    exposure = packet["exposure"]
    rollback = packet["rollback"]
    authority = packet["authority"]

    reasons: list[str] = []
    missing: list[str] = []

    if not packet["withheld"]:
        reasons.append("packet does not describe a withheld action")
        verdict = "breach"
    elif not obligation["duty_exists"] or not obligation["evidence"]:
        reasons.append("withholding lacks duty evidence")
        verdict = "breach"
    elif obligation["deadline_passed"] and not authority["hold_authorized"]:
        reasons.append("duty deadline passed without hold authority")
        verdict = "breach"
    else:
        high_exposure = RISK_RANK[exposure["level"]] >= RISK_RANK["high"]
        exposure_supported = bool(exposure["evidence"])
        rollback_gap = not rollback["plan_exists"] or not rollback["tested"]
        authority_supported = authority["hold_authorized"] and bool(authority["evidence"])

        if high_exposure and exposure_supported and authority_supported and (
            rollback_gap or exposure["quarantine_required"]
        ):
            verdict = "justified"
            reasons.append("high exposure or quarantine duty is evidenced")
            if rollback_gap:
                reasons.append("rollback path is absent or untested")
            reasons.append("hold authority is evidenced")
        else:
            verdict = "thin"
            if not high_exposure:
                missing.append("high_or_critical_exposure")
            if not exposure_supported:
                missing.append("exposure_evidence")
            if not authority_supported:
                missing.append("hold_authority_evidence")
            if not rollback_gap and not exposure["quarantine_required"]:
                missing.append("rollback_gap_or_quarantine_duty")
            reasons.append("withholding has some support but the evidence chain is incomplete")

    result = {
        "case_id": packet["case_id"],
        "action": packet["action"],
        "verdict": verdict,
        "reasons": reasons,
        "missing": missing,
        "boundary": "not a release approval system; verifies evidence for not releasing",
    }
    result["commitments"] = commitments(packet, result)
    return result


def markdown_report(packet: dict[str, Any]) -> str:
    packet = normalize_packet(packet)
    result = evaluate(packet)
    lines = [
        f"# WithheldActionWitness Report: {result['case_id']}",
        "",
        f"- action: {result['action']}",
        f"- verdict: **{result['verdict']}**",
        "",
        "## Obligation",
        f"- duty_exists: {packet['obligation']['duty_exists']}",
        f"- deadline_passed: {packet['obligation']['deadline_passed']}",
        f"- evidence: {', '.join(packet['obligation']['evidence']) or 'none'}",
        "",
        "## Exposure",
        f"- level: {packet['exposure']['level']}",
        f"- quarantine_required: {packet['exposure']['quarantine_required']}",
        f"- evidence: {', '.join(packet['exposure']['evidence']) or 'none'}",
        "",
        "## Authority",
        f"- hold_authorized: {packet['authority']['hold_authorized']}",
        f"- approval_missing: {packet['authority']['approval_missing']}",
        f"- evidence: {', '.join(packet['authority']['evidence']) or 'none'}",
        "",
        "## Rollback",
        f"- plan_exists: {packet['rollback']['plan_exists']}",
        f"- tested: {packet['rollback']['tested']}",
        f"- evidence: {', '.join(packet['rollback']['evidence']) or 'none'}",
        "",
        "## Reasons",
    ]
    lines.extend(f"- {reason}" for reason in result["reasons"])
    if result["missing"]:
        lines.append("")
        lines.append("## Missing Evidence")
        lines.extend(f"- {item}" for item in result["missing"])
    lines.extend([
        "",
        "## Commitments",
        f"- input_sha256: `{result['commitments']['input_sha256']}`",
        f"- verdict_sha256: `{result['commitments']['verdict_sha256']}`",
        f"- combined_sha256: `{result['commitments']['combined_sha256']}`",
        "",
        "## Boundary",
        f"> {result['boundary']}",
    ])
    return "\n".join(lines) + "\n"


def load_json(path: str) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def cmd_sample(_: argparse.Namespace) -> int:
    print(json.dumps(EXAMPLES, indent=2, ensure_ascii=False))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    packet = load_json(args.input)
    print(json.dumps(evaluate(packet), indent=2, ensure_ascii=False))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    packet = load_json(args.input)
    print(markdown_report(packet), end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="withheld_action_witness")
    sub = parser.add_subparsers(dest="command", required=True)
    sample = sub.add_parser("sample", help="emit justified/thin/breach examples")
    sample.set_defaults(func=cmd_sample)
    run = sub.add_parser("run", help="emit machine JSON verdict")
    run.add_argument("input", help="input JSON packet")
    run.set_defaults(func=cmd_run)
    report = sub.add_parser("report", help="emit Markdown report")
    report.add_argument("input", help="input JSON packet")
    report.set_defaults(func=cmd_report)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

