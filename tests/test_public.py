"""Public smoke tests for CORP decisions."""

from __future__ import annotations

from corpx import batch, decide, parse_policy


def test_policy_value_is_parsed() -> None:
    parsed = parse_policy({"Cross-Origin-Resource-Policy": "same-origin"})
    assert parsed["value"] == "same-origin"
    assert parsed["source"] == "enforce"
    assert parsed["codes"] == []


def test_cross_site_load_is_blocked() -> None:
    result = decide({"Cross-Origin-Resource-Policy": "same-origin"}, "cross-site")
    assert result["allowed"] is False
    assert result["codes"] == ["corp-blocked"]


def test_report_only_violation_does_not_block() -> None:
    result = decide({"cross-origin-resource-policy-report-only": "same-origin"}, "cross-site")
    assert result["allowed"] is True
    assert result["codes"] == ["corp-blocked"]


def test_absent_policy_allows_everything() -> None:
    assert decide({}, "cross-site") == {"allowed": True, "codes": []}


def test_batch_counts_verdicts() -> None:
    entries = [
        {"headers": {"cross-origin-resource-policy": "same-origin"}, "relation": "same-origin"},
        {"headers": {}, "relation": "cross-site"},
    ]
    report = batch(entries)
    assert report["allowed"] == 2
    assert report["blocked"] == 0
    assert report["codes"] == []