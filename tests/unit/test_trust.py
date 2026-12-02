# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Session Trust Score and Adaptive Trust."""

from __future__ import annotations

from zt_broker.domain.types import DecisionOutcome, Signal
from zt_broker.trust.tracker import TrustTracker


def test_trust_decays_on_signals_and_recovers_on_clean_calls() -> None:
    tracker = TrustTracker()
    initial = tracker.snapshot("finance", "run-1")
    assert initial.effective_trust == 100.0
    assert initial.adaptive_risk_offset == 0.0

    sig = (
        Signal(
            detector="injection",
            category="instruction_override",
            severity=0.9,
            confidence=0.9,
            evidence="override",
        ),
    )
    after_attack = tracker.record_outcome(
        agent_id="finance",
        session_id="run-1",
        outcome=DecisionOutcome.BLOCK,
        signals=sig,
        risk_score=85.0,
    )
    assert after_attack < 70.0

    recovered = tracker.record_outcome(
        agent_id="finance",
        session_id="run-1",
        outcome=DecisionOutcome.ALLOW,
        signals=(),
        risk_score=0.0,
    )
    assert recovered == after_attack + 2.0


def test_adaptive_trust_across_runs_never_blocks_clean_new_run() -> None:
    tracker = TrustTracker()
    sig = (
        Signal(
            detector="dlp",
            category="iban_exfil",
            severity=0.95,
            confidence=0.95,
            evidence="iban",
        ),
    )
    for idx in range(25):
        tracker.record_outcome(
            agent_id="finance",
            session_id=f"attack-run-{idx}",
            outcome=DecisionOutcome.BLOCK,
            signals=sig,
            risk_score=95.0,
        )

    # New independent legitimate run still starts above monitor/block thresholds
    clean_snap = tracker.snapshot("finance", "clean-new-run")
    assert clean_snap.session_trust == 100.0
    assert clean_snap.agent_ema_trust >= 75.0
    assert clean_snap.effective_trust >= 93.75
    assert clean_snap.adaptive_risk_offset <= 6.25
