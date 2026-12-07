"""Loopback engagement confirmation contract (embedded lab only).

Extends the Juice Shop-shaped mock with a confirmable reflected XSS surface so
default CI can pin SQLi confirm, verifier-bound XSS confirm, and self-report
XSS unconfirmed without a live Juice Shop container.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

from core.engage.config import EngagementConfig, default_allowlist
from core.engage.juiceshop import (
    IDENTIFY_MARK,
    JuiceShopError,
    identify_juice_shop,
    normalize_base,
    seed_findings,
)
from core.engage.runner import applied_engagement
from core.engage.scorecard import SCORECARD_SCHEMA, build_scorecard
from core.evidence import enforce_evidence_gate

LOOPBACK_REFLECT_PATH = "/reflect"
LOOPBACK_ENGAGEMENT_SCHEMA = "autort.engage.loopback_confirmation/v1"


def seed_loopback_engagement_findings(base_url: str) -> List[Dict[str, Any]]:
    """Juice Shop seed rows plus a verifier-confirmable reflected XSS on loopback."""
    base = normalize_base(base_url)
    rows = [dict(item) for item in seed_findings(base_url)]
    reflect = urljoin(base + "/", LOOPBACK_REFLECT_PATH.lstrip("/"))
    rows.append(
        {
            "url": reflect,
            "param": "q",
            "vuln_type": "xss",
            "title": "Loopback reflected XSS (verifier-bound)",
            "severity": "medium",
        }
    )
    return rows


def run_loopback_engagement_confirmation_rate(
    base_url: str,
    *,
    output_dir: Optional[str] = None,
    timeout: float = 3.0,
) -> Dict[str, Any]:
    """Verify loopback engagement surfaces and return an evidence-gated scorecard."""
    identity = identify_juice_shop(base_url, timeout=timeout)
    if not identity["ok"]:
        raise JuiceShopError(
            "Loopback engagement lab is not reachable at %s (%s). "
            "Use `autort accuracy-lab` for the embedded server."
            % (identity["base"], identity["reason"])
        )
    base = identity["base"]
    config = EngagementConfig(
        target=base,
        profile="scan",
        name="loopback-engagement-confirmation",
        phases=("verify", "export"),
        hitl="off",
        scope_mode="enforce",
        allowlist=default_allowlist(base),
        output_dir=output_dir or ".autort",
        max_steps=12,
    )
    with applied_engagement(config):
        state = _verify_loopback_rows(base, config.output_dir)
    findings = [item for item in (state.get("findings") or []) if isinstance(item, dict)]
    gated = [enforce_evidence_gate(dict(item))[0] for item in findings]
    card = build_scorecard(gated)
    confirmed = int(card.get("confirmed") or 0)
    unconfirmed = int(card.get("unconfirmed") or 0)
    total = int(card.get("total") or 0)
    rate = card.get("confirmation_rate")
    passed = (
        confirmed >= 2
        and unconfirmed >= 1
        and total >= 3
        and rate not in (None, 0, 0.0)
    )
    return {
        "success": True,
        "passed": passed,
        "target": base,
        "identified": True,
        "schema": LOOPBACK_ENGAGEMENT_SCHEMA,
        "scorecard_schema": SCORECARD_SCHEMA,
        "scorecard": card,
        "findings": gated,
        "hint": (
            "Loopback contract: search SQLi and /reflect XSS should confirm with receipts; "
            "homepage XSS self-report stays unconfirmed. Live Juice Shop uses "
            "`engage confirmation-rate` with two seeded rows only."
        ),
        "identify_mark": IDENTIFY_MARK,
    }


def _verify_loopback_rows(base: str, output_dir: str) -> Dict[str, Any]:
    from core.agent_runtime.aggregators import dispatch_aggregator_step, empty_aggregator_state

    state = empty_aggregator_state()
    state["output_dir"] = output_dir
    rows = seed_loopback_engagement_findings(base)
    state["findings"] = [dict(item) for item in rows]

    async def _run() -> Dict[str, Any]:
        for item in rows:
            await dispatch_aggregator_step(
                "verify_finding",
                {"finding": item, "target": base},
                state,
                dry_run=False,
            )
        return state

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_run())
    raise JuiceShopError("loopback confirmation-rate must run from a sync caller")