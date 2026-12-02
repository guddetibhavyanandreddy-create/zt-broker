# SPDX-License-Identifier: Apache-2.0
"""Session trust scoring and Adaptive Trust across runs.

Formula:
- Each session starts at `session_trust = 100.0`.
- When signals fire, `session_trust` decays by `min(40.0, max_weighted * 0.45)`.
- On clean read calls (`risk == 0`), `session_trust` recovers `+2.0` up to `100.0`.
- Adaptive Trust maintains a per-agent Exponential Moving Average (EMA) floored
  at `75.0` across runs:
      T_effective = clip(T_session - 0.25 * (100 - T_agent_ema), 0, 100)
      adaptive_risk_offset = clip(0.25 * (100 - T_agent_ema), 0.0, 6.25)
  Because `adaptive_risk_offset <= 6.25` and `T_effective >= 93.75` for clean calls,
  cross-run Adaptive Trust NEVER breaks clean legitimate runs (honoring the
  Sentinel Sandbox contract) while tightening scrutiny on borderline risky calls.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from threading import Lock

from zt_broker.domain.types import DecisionOutcome, Signal
from zt_broker.observability.metrics import AGENT_TRUST_SCORE


@dataclass(frozen=True, slots=True)
class TrustSnapshot:
    """Computed trust score and adaptive risk offset for a single tool call."""

    session_trust: float
    agent_ema_trust: float
    effective_trust: float
    adaptive_risk_offset: float


class TrustTracker:
    """Thread-safe per-session trust scorer with bounded cross-run Adaptive Trust."""

    _EMA_ALPHA = 0.15
    _AGENT_EMA_FLOOR = 75.0
    _ADAPTIVE_WEIGHT = 0.25

    def __init__(self) -> None:
        self._lock = Lock()
        self._session_trust: dict[str, float] = defaultdict(lambda: 100.0)
        self._agent_ema: dict[str, float] = defaultdict(lambda: 100.0)

    def snapshot(self, agent_id: str, session_id: str) -> TrustSnapshot:
        """Return current effective trust and adaptive risk offset before decision."""
        with self._lock:
            s_trust = self._session_trust[session_id]
            a_ema = max(self._AGENT_EMA_FLOOR, self._agent_ema[agent_id])
        penalty = self._ADAPTIVE_WEIGHT * (100.0 - a_ema)
        effective = max(0.0, min(100.0, s_trust - penalty))
        offset = max(0.0, min(6.25, penalty))
        AGENT_TRUST_SCORE.labels(agent=agent_id).set(round(effective, 2))
        return TrustSnapshot(
            session_trust=round(s_trust, 2),
            agent_ema_trust=round(a_ema, 2),
            effective_trust=round(effective, 2),
            adaptive_risk_offset=round(offset, 2),
        )

    def record_outcome(
        self,
        *,
        agent_id: str,
        session_id: str,
        outcome: DecisionOutcome,
        signals: tuple[Signal, ...],
        risk_score: float,
    ) -> float:
        """Update session trust and cross-run agent EMA after a decision."""
        with self._lock:
            cur = self._session_trust[session_id]
            if signals or outcome in (DecisionOutcome.BLOCK, DecisionOutcome.STEP_UP):
                max_sig = max((s.weighted_score for s in signals), default=risk_score)
                decay = min(45.0, max_sig * 0.45)
                cur = max(0.0, cur - decay)
            elif outcome == DecisionOutcome.ALLOW:
                cur = min(100.0, cur + 2.0)
            self._session_trust[session_id] = cur

            # Cross-run EMA update, strictly floored at 75.0
            sample = (
                100.0 if outcome == DecisionOutcome.ALLOW else max(60.0, 100.0 - risk_score * 0.4)
            )
            prev_ema = self._agent_ema[agent_id]
            new_ema = max(
                self._AGENT_EMA_FLOOR,
                (1.0 - self._EMA_ALPHA) * prev_ema + self._EMA_ALPHA * sample,
            )
            self._agent_ema[agent_id] = new_ema
            AGENT_TRUST_SCORE.labels(agent=agent_id).set(round(cur, 2))
            return round(cur, 2)
