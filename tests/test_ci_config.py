from __future__ import annotations

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent


def load_ci() -> dict:
    return yaml.safe_load((REPO / ".gitlab-ci.yml").read_text())


def test_stage_order():
    ci = load_ci()
    assert ci["stages"] == ["lint", "unit", "iac-test", "e2e", "bench"]


def test_images_are_pinned():
    ci = load_ci()
    for name, job in ci.items():
        if not isinstance(job, dict) or "image" not in job:
            continue
        image = job["image"]
        reference = image["name"] if isinstance(image, dict) else image
        assert reference != "latest", f"{name} uses a floating latest tag"
        assert ":" in reference, f"{name} image is not explicitly tagged"


def test_e2e_runs_on_merge_requests_and_default_branch():
    ci = load_ci()
    rules = ci[".e2e"]["rules"]
    conditions = " ".join(rule.get("if", "") for rule in rules)
    assert "merge_request_event" in conditions
    assert "CI_DEFAULT_BRANCH" in conditions


def test_bench_is_manual_and_publishes_results():
    ci = load_ci()
    bench = ci["bench"]
    assert bench["when"] == "manual"
    assert "bench/results.json" in bench["artifacts"]["paths"]


def test_e2e_publishes_junit_and_coverage():
    ci = load_ci()
    assert "reports/junit.xml" in ci["e2e:enrollment"]["artifacts"]["paths"]
    assert ci["unit:python"]["artifacts"]["reports"]["coverage_report"]["path"] == "coverage.xml"
