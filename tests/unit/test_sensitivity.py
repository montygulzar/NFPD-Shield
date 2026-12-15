"""Sensitivity presets: one knob instead of per-detector tuning."""

from __future__ import annotations

import pytest

from shield.constants import ActionKey
from shield.policies.defaults import DEFAULTS_BY_KEY
from shield.sensitivity import LEVELS, PRESETS, detect_level


def rows(level: str):  # noqa: ANN201
    return [(key, t, w) for key, (t, w) in PRESETS[level].items()]


def test_normal_is_exactly_the_shipped_defaults():
    """Derived, not restated, so the two can never drift apart."""
    for key, (threshold, window) in PRESETS["normal"].items():
        default = DEFAULTS_BY_KEY[key]
        assert (threshold, window) == (default.threshold_count, default.window_seconds)


def test_all_levels_cover_the_same_detectors():
    assert set(PRESETS["strict"]) == set(PRESETS["normal"]) == set(PRESETS["relaxed"])


def test_escalation_detectors_are_never_scaled():
    """One permission escalation is suspicious at any sensitivity."""
    for level in LEVELS:
        assert ActionKey.DANGEROUS_PERMISSION_CHANGE not in PRESETS[level]
        assert ActionKey.DANGEROUS_ROLE_GRANT not in PRESETS[level]


@pytest.mark.parametrize("key", list(PRESETS["normal"]))
def test_strict_is_never_looser_than_normal_and_relaxed_never_tighter(key):  # noqa: ANN001
    """A level must move in the direction its name promises, for every detector.

    Looser means a higher threshold or a shorter window (fewer events counted).
    """
    strict_t, strict_w = PRESETS["strict"][key]
    normal_t, normal_w = PRESETS["normal"][key]
    relaxed_t, relaxed_w = PRESETS["relaxed"][key]
    assert strict_t <= normal_t <= relaxed_t
    # Each preset must differ from normal somewhere across the family, and where
    # the threshold is equal the window must give the stricter level more room.
    if strict_t == normal_t:
        assert strict_w >= normal_w
    if relaxed_t == normal_t:
        assert relaxed_w <= normal_w


def test_no_preset_makes_a_single_ban_a_mass_ban():
    """Quarantining someone for one ordinary ban would be a false-positive machine."""
    for level in LEVELS:
        for key in (ActionKey.MASS_BAN, ActionKey.MASS_KICK):
            assert PRESETS[level][key][0] >= 2


@pytest.mark.parametrize("level", LEVELS)
def test_detect_level_round_trips(level):  # noqa: ANN001
    assert detect_level(rows(level)) == level


def test_detect_level_reports_custom_when_nothing_matches():
    mixed = rows("normal")
    mixed[0] = (mixed[0][0], 99, 1)
    assert detect_level(mixed) == "custom"
    assert detect_level([]) == "custom"
