# SPDX-License-Identifier: Apache-2.0
"""Property-based tests (Hypothesis) for RequestNormalizer."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from zt_broker.normalize.canonicalizer import canonicalize_text, normalize_surface


@settings(max_examples=100, deadline=None)
@given(text=st.text(max_size=500))
def test_canonicalizer_never_crashes_and_surface_is_idempotent(text: str) -> None:
    once = normalize_surface(text)
    twice = normalize_surface(once)
    assert once == twice

    payload = canonicalize_text(text, max_depth=3)
    assert isinstance(payload.canonical_text, str)
    assert len(payload.decoded_layers) <= 100
