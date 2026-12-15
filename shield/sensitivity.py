"""One knob instead of twelve: how easily Shield triggers.

``/shield sensitivity strict|normal|relaxed`` rewrites the rate thresholds of every
rate-based detector at once. There is deliberately no per-detector tuning on the
command surface: a preset is easier to reason about, and the sensible answer to
"it's too jumpy" is "relax it", not "edit twelve numbers".

``normal`` is *derived from the shipped defaults* rather than restated, so the two
can never disagree. Escalation detectors (permission escalation, dangerous role
grant) are not scaled: one event is already suspicious at any sensitivity.
"""

from __future__ import annotations

from collections.abc import Iterable

from shield.constants import ActionKey
from shield.policies.defaults import DEFAULTS_BY_KEY

LEVELS: tuple[str, ...] = ("strict", "normal", "relaxed")

#: (threshold, window seconds) per detector for the non-default levels.
_STRICT: dict[ActionKey, tuple[int, int]] = {
    ActionKey.MASS_BAN: (2, 30),
    ActionKey.MASS_KICK: (2, 30),
    ActionKey.CHANNEL_DELETE: (1, 30),
    ActionKey.CHANNEL_CREATE_FLOOD: (3, 30),
    ActionKey.ROLE_DELETE: (1, 30),
    ActionKey.ROLE_CREATE_FLOOD: (3, 30),
    ActionKey.MASS_MENTION: (4, 10),
    ActionKey.JOIN_FLOOD: (5, 20),
    ActionKey.MESSAGE_SPAM: (5, 8),
    ActionKey.DUPLICATE_SPAM: (3, 15),
}
_RELAXED: dict[ActionKey, tuple[int, int]] = {
    ActionKey.MASS_BAN: (4, 15),
    ActionKey.MASS_KICK: (4, 15),
    ActionKey.CHANNEL_DELETE: (3, 15),
    ActionKey.CHANNEL_CREATE_FLOOD: (6, 20),
    ActionKey.ROLE_DELETE: (3, 15),
    ActionKey.ROLE_CREATE_FLOOD: (6, 20),
    ActionKey.MASS_MENTION: (8, 10),
    ActionKey.JOIN_FLOOD: (12, 20),
    ActionKey.MESSAGE_SPAM: (8, 8),
    ActionKey.DUPLICATE_SPAM: (6, 15),
}
_NORMAL: dict[ActionKey, tuple[int, int]] = {
    key: (DEFAULTS_BY_KEY[key].threshold_count, DEFAULTS_BY_KEY[key].window_seconds)
    for key in _STRICT
}

PRESETS: dict[str, dict[ActionKey, tuple[int, int]]] = {
    "strict": _STRICT,
    "normal": _NORMAL,
    "relaxed": _RELAXED,
}

DESCRIPTIONS: dict[str, str] = {
    "strict": "Triggers fast and on smaller bursts. Best for a quiet or high-value server; "
    "expect more false alarms from busy staff.",
    "normal": "The default. A fast burst of destructive actions trips it; routine "
    "moderation doesn't.",
    "relaxed": "Needs a bigger burst. Best for large, busy servers with an active mod team.",
}


def detect_level(rows: Iterable[tuple[ActionKey, int, int]]) -> str:
    """The preset the live policies match, or ``custom`` if none does."""
    live = {key: (threshold, window) for key, threshold, window in rows}
    for level in LEVELS:
        if all(live.get(key) == values for key, values in PRESETS[level].items()):
            return level
    return "custom"


async def apply_level(uow, guild_id: int, level: str, updated_by: int) -> int:  # noqa: ANN001
    """Write a preset to every rate detector. Returns the new policy version."""
    if level not in PRESETS:
        raise ValueError(f"unknown sensitivity {level!r}; choose one of {', '.join(LEVELS)}")
    await uow.guilds.ensure(guild_id)
    for key, (threshold, window) in PRESETS[level].items():
        await uow.policies.set_values(
            guild_id,
            key,
            updated_by=updated_by,
            threshold_count=threshold,
            window_seconds=window,
        )
    return await uow.guilds.bump_policy_version(guild_id)
