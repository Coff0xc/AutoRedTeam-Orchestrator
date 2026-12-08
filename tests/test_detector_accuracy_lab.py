"""Default-CI loopback accuracy suite for a small detector set.

The live Juice Shop confirmation-rate test stays marked integration/network.
This lab runs in the fast suite.
"""

from __future__ import annotations

from typing import Iterator

import pytest

from core.detectors.accuracy_lab import (
    ACCURACY_SCHEMA,
    ACCURACY_SUITE,
    run_local_accuracy_suite,
    score_cors,
    score_juice_shop_confirmation,
    score_open_redirect,
    score_security_headers,
)
from core.detectors.loopback_lab import embedded_loopback_lab

pytestmark = [pytest.mark.unit]


@pytest.fixture
def accuracy_lab() -> Iterator[str]:
    with embedded_loopback_lab() as base_url:
        yield base_url


def test_local_accuracy_suite_passes(accuracy_lab: str):
    report = run_local_accuracy_suite(accuracy_lab)

    assert report["schema"] == ACCURACY_SCHEMA
    assert report["suite"] == ACCURACY_SUITE
    assert report["passed"] is True
    assert len(report["cases"]) == 4
    assert all(case["passed"] for case in report["cases"])


def test_security_header_lab_scores_true_positive_and_true_negative(accuracy_lab: str):
    card = score_security_headers(accuracy_lab)

    assert card["schema"] == ACCURACY_SCHEMA
    assert card["passed"] is True
    assert card["summary"]["tp"] == 3
    assert card["summary"]["tn"] == 3
    assert card["summary"]["fp"] == 0
    assert card["summary"]["fn"] == 0


def test_cors_lab_detects_weak_not_strict(accuracy_lab: str):
    card = score_cors(accuracy_lab)
    assert card["passed"] is True
    assert card["summary"]["tp"] == 1
    assert card["summary"]["tn"] == 1


def test_open_redirect_lab_detects_vuln_not_safe(accuracy_lab: str):
    card = score_open_redirect(accuracy_lab)
    assert card["passed"] is True
    assert card["summary"]["tp"] == 1
    assert card["summary"]["tn"] == 1


def test_engagement_confirmation_lab_on_mock(accuracy_lab: str):
    card = score_juice_shop_confirmation(accuracy_lab)
    assert card["detector"] == "engagement_confirmation"
    assert card["passed"] is True
    assert card["summary"]["confirmed"] >= 2
    assert card["summary"]["unconfirmed"] >= 1
    assert card["summary"]["total"] >= 3


def test_accuracy_lab_rejects_non_loopback():
    with pytest.raises(ValueError, match="loopback"):
        score_security_headers("http://example.com")
