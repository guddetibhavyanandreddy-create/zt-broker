# SPDX-License-Identifier: Apache-2.0
"""Property-based tests (Hypothesis) proving deny-by-default holds in PolicyEvaluator."""

from __future__ import annotations

from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from zt_broker.domain.types import ActionType, Classification, ToolCallContext
from zt_broker.policy.evaluator import PolicyEvaluator
from zt_broker.policy.loader import PolicyManager

_BUNDLE = PolicyManager(Path("policies")).load_initial()
_EVAL = PolicyEvaluator()
_KNOWN_ALLOWED = {tool for policy in _BUNDLE.agents.values() for tool in policy.allowed_tools}


@settings(max_examples=60, deadline=None)
@given(
    agent=st.text(min_size=1, max_size=24),
    tool=st.text(min_size=1, max_size=32).filter(lambda t: t not in _KNOWN_ALLOWED),
    resource=st.text(min_size=1, max_size=32),
    classification=st.sampled_from(list(Classification)),
)
def test_unknown_tools_are_always_denied_by_default(
    agent: str,
    tool: str,
    resource: str,
    classification: Classification,
) -> None:
    ctx = ToolCallContext(
        request_id="prop",
        run_id="prop",
        session_id="prop",
        agent_id=agent,
        claimed_agent_id=agent,
        identity_verified=True,
        tool=tool,
        args={},
        resource=resource,
        action=ActionType.WRITE,
        classification=classification,
        contains_external_content=False,
    )
    res = _EVAL.evaluate(ctx, _BUNDLE)
    assert not res.allowed
    assert res.hard_block
