"""The checks behind ``/shield test``.

Two jobs, both read-only with respect to members:

``run_checks``
    A tick / warning / cross report on everything that decides whether Shield can
    do its job in this server: permissions, role hierarchy, the quarantine role,
    the log channel (it really posts a clearly-marked sample alert), the mod bot,
    the database and the gateway intents. It is modelled on the mod bot's
    ``/debug`` health report.

``simulate_quarantine``
    "What would happen to *this* member?" It runs the very planner the real
    quarantine uses, so the answer is exactly what the real thing would do. It is
    deliberately not a synthetic event pushed through the live pipeline, which
    would write incidents and arm cooldowns; this changes nothing at all.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any

from shield import ui
from shield.constants import CRITICAL_PERMISSIONS
from shield.enforcement.safety import (
    permissions_set,
    plan_role_strip,
    role_views_from_member,
)
from shield.policies.trust import TrustDecision


class Level(enum.IntEnum):
    OK = 0
    WARN = 1
    FAIL = 2

    @property
    def icon(self) -> str:
        return {Level.OK: ui.TICK, Level.WARN: ui.WARN, Level.FAIL: ui.CROSS}[self]


@dataclass(frozen=True, slots=True)
class Check:
    group: str
    name: str
    level: Level
    detail: str = ""

    def line(self) -> str:
        return f"{self.level.icon} **{self.name}**" + (f" - {self.detail}" if self.detail else "")


def tally(checks: list[Check]) -> tuple[int, int, int]:
    """(ok, warnings, failures)."""
    counts = [0, 0, 0]
    for check in checks:
        counts[int(check.level)] += 1
    return counts[0], counts[1], counts[2]


#: (permission, label, level if missing, why it matters)
PERMISSIONS: tuple[tuple[str, str, Level, str], ...] = (
    ("view_audit_log", "View Audit Log", Level.FAIL,
     "without it I can't tell who did something, so I never act"),
    ("manage_roles", "Manage Roles", Level.FAIL, "needed to quarantine anyone"),
    ("moderate_members", "Moderate Members", Level.WARN, "to mute quarantined members and spammers"),
    ("manage_guild", "Manage Server", Level.WARN, "for lockdown and raid mode"),
    ("manage_channels", "Manage Channels", Level.WARN, "for slowmode during lockdown"),
    ("manage_messages", "Manage Messages", Level.WARN, "to clean up spam"),
)


def check_permissions(guild) -> list[Check]:  # noqa: ANN001
    perms = permissions_set(getattr(getattr(guild, "me", None), "guild_permissions", None))
    is_admin = "administrator" in perms
    out: list[Check] = []
    for key, label, level, why in PERMISSIONS:
        if is_admin or key in perms:
            out.append(Check("Permissions", label, Level.OK))
        else:
            out.append(Check("Permissions", label, level, why))
    return out


def dangerous_roles_above(guild) -> list[Any]:  # noqa: ANN001
    """Roles at or above Shield that carry a critical permission and can't be contained.

    Integration-managed roles are left out: they belong to bots, can't be removed
    from anyone by any means, and would only add noise.
    """
    me = getattr(guild, "me", None)
    top = int(getattr(getattr(me, "top_role", None), "position", 0) or 0)
    found = []
    for role in getattr(guild, "roles", ()):
        is_default = role.is_default() if callable(getattr(role, "is_default", None)) else False
        if is_default or getattr(role, "managed", False):
            continue
        if int(getattr(role, "position", 0)) < top:
            continue
        if int(getattr(role, "id", 0)) == int(getattr(getattr(me, "top_role", None), "id", -1)):
            continue
        granted = permissions_set(getattr(role, "permissions", None))
        if "administrator" in granted or any(p in granted for p in CRITICAL_PERMISSIONS):
            found.append(role)
    return found


def check_hierarchy(guild) -> Check:  # noqa: ANN001
    above = dangerous_roles_above(guild)
    if not above:
        return Check("Hierarchy", "Role position", Level.OK, "I'm above every powerful role")
    names = ", ".join(f"`{r.name}`" for r in above[:5]) + (" ..." if len(above) > 5 else "")
    return Check(
        "Hierarchy",
        "Role position",
        Level.WARN,
        f"{len(above)} powerful role(s) are above me ({names}). Whoever holds them "
        "can't be quarantined. Drag my role higher.",
    )


def check_quarantine_role(guild, settings) -> Check:  # noqa: ANN001
    role_id = getattr(settings, "quarantine_role_id", None)
    role = guild.get_role(int(role_id)) if role_id and hasattr(guild, "get_role") else None
    if role is None:
        return Check("Quarantine", "Quarantined role", Level.FAIL, "missing. Run `/shield setup`.")
    me = getattr(guild, "me", None)
    top = int(getattr(getattr(me, "top_role", None), "position", 0) or 0)
    if getattr(role, "managed", False) or int(getattr(role, "position", 0)) >= top:
        return Check(
            "Quarantine", "Quarantined role", Level.FAIL, f"{role.mention} is above my role, so I "
            "can't assign it. Move my role above it."
        )
    granted = sorted(permissions_set(getattr(role, "permissions", None)))
    if granted:
        return Check(
            "Quarantine", "Quarantined role", Level.WARN,
            f"{role.mention} grants {', '.join(granted[:4])}. It should have no permissions.",
        )
    return Check("Quarantine", "Quarantined role", Level.OK, f"{role.mention}, no permissions")


def check_mod_bot(guild, settings) -> Check:  # noqa: ANN001
    bot_id = getattr(settings, "mod_bot_id", None)
    if not bot_id:
        return Check(
            "Mod bot", "Mod bot", Level.WARN,
            "not set. Shield would blame the bot, not the moderator. `/shield modbot`.",
        )
    member = guild.get_member(int(bot_id)) if hasattr(guild, "get_member") else None
    if member is None:
        return Check("Mod bot", "Mod bot", Level.WARN, f"<@{bot_id}> isn't in this server.")
    if not getattr(member, "bot", False):
        return Check("Mod bot", "Mod bot", Level.FAIL, f"{member.mention} isn't a bot.")
    return Check("Mod bot", "Mod bot", Level.OK, f"reading moderators from {member.mention}")


def check_protection(settings) -> Check:  # noqa: ANN001
    if not getattr(settings, "setup_complete", False):
        return Check("Protection", "Protection", Level.FAIL, "not set up. Run `/shield setup`.")
    if getattr(settings, "paused", False):
        return Check("Protection", "Protection", Level.WARN, "paused. `/shield on` to resume.")
    if not getattr(settings, "enabled", False):
        return Check("Protection", "Protection", Level.FAIL, "off. Run `/shield setup`.")
    return Check("Protection", "Protection", Level.OK, "on")


def check_intents(bot) -> list[Check]:  # noqa: ANN001
    intents = getattr(bot, "intents", None)
    out = []
    if not getattr(intents, "members", True):
        out.append(Check(
            "System", "Members intent", Level.WARN,
            "off: join-flood and role-grant detection can't work",
        ))
    if not getattr(intents, "message_content", True):
        out.append(Check(
            "System", "Message Content intent", Level.WARN,
            "off: repeated-message detection is limited to message rate",
        ))
    if not out:
        out.append(Check("System", "Gateway intents", Level.OK, "members and message content on"))
    return out


async def run_checks(bot, guild, settings) -> list[Check]:  # noqa: ANN001
    """Everything ``/shield test`` verifies. Posts one sample alert to the log channel."""
    checks: list[Check] = [check_protection(settings)]
    checks.extend(check_permissions(guild))
    checks.append(check_hierarchy(guild))
    checks.append(check_quarantine_role(guild, settings))

    channel_id = getattr(settings, "log_channel_id", None)
    if channel_id:
        ok, detail = await bot.notifier.send_test_alert(guild, channel_id)
        checks.append(Check("Alerts", "Log channel", Level.OK if ok else Level.FAIL, detail))
    else:
        checks.append(
            Check("Alerts", "Log channel", Level.FAIL, "not set. Run `/shield setup`.")
        )

    checks.append(check_mod_bot(guild, settings))

    db_ok, db_error = await bot.db.ping()
    checks.append(
        Check("System", "Database", Level.OK if db_ok else Level.FAIL,
              "connected" if db_ok else (db_error or "unreachable").split(":")[0])
    )
    checks.extend(check_intents(bot))
    degraded = getattr(getattr(bot, "pipeline", None), "correlator", None)
    reason = getattr(degraded, "degraded_guilds", {}).get(guild.id) if degraded else None
    if reason:
        checks.append(Check("System", "Audit log", Level.WARN, str(reason)))
    return checks


# ---------------------------------------------------------------------
# Simulation
# ---------------------------------------------------------------------
@dataclass(slots=True)
class Simulation:
    level: Level
    headline: str
    pulled: list[str] = field(default_factory=list)
    blocked: list[tuple[str, str]] = field(default_factory=list)
    mute: str = ""


def simulate_quarantine(
    guild,  # noqa: ANN001
    member,  # noqa: ANN001
    trust: TrustDecision,
) -> Simulation:
    """What a real quarantine would do to ``member``. Changes nothing."""
    me = getattr(guild, "me", None)
    owner_id = getattr(guild, "owner_id", None)
    if trust.is_guild_owner or (owner_id is not None and int(member.id) == int(owner_id)):
        return Simulation(Level.OK, "Server owner: Shield never acts on the owner.")
    if me is not None and int(member.id) == int(me.id):
        return Simulation(Level.OK, "That's me: I never act on myself.")
    if trust.trusted:
        return Simulation(Level.OK, f"Trusted ({trust.basis.replace('_', ' ')}): I'd ignore them.")

    top = int(getattr(getattr(me, "top_role", None), "position", 0) or 0)
    plan = plan_role_strip(
        actor=role_views_from_member(member, guild.id),
        bot_top_position=top,
        guild_owner_id=owner_id,
        bot_user_id=getattr(me, "id", None),
        guild_id=guild.id,
        dangerous_only=False,
    )
    perms = permissions_set(getattr(me, "guild_permissions", None))
    can_roles = "administrator" in perms or "manage_roles" in perms
    # Only dangerous roles out of reach matter; a harmless one (e.g. Booster) doesn't.
    risky = [(r, why) for r, why in plan.blocked if r.is_dangerous]
    can_mute = ("administrator" in perms or "moderate_members" in perms) and not risky

    sim = Simulation(
        Level.OK,
        "",
        pulled=[r.name for r in plan.removable],
        blocked=[(r.name, why) for r, why in risky],
    )
    if not can_roles:
        sim.level = Level.FAIL
        sim.headline = "I can't do this: I'm missing **Manage Roles**."
    elif risky and not plan.removable:
        sim.level = Level.FAIL
        sim.headline = "I could NOT contain them: their powerful roles are out of my reach."
    elif risky:
        sim.level = Level.WARN
        sim.headline = (
            f"Partial: {len(plan.removable)} role(s) pulled, {len(risky)} powerful role(s) out of reach."
        )
    elif not plan.removable:
        sim.headline = "They hold no roles I could pull, so quarantine would only mark and mute them."
    else:
        sim.headline = f"Would be quarantined: {len(plan.removable)} role(s) pulled."
    if can_roles:
        sim.mute = "muted for 28 days" if can_mute else "not muted (can't, or a role stays out of reach)"
    return sim


def render_simulation(member, sim: Simulation) -> str:  # noqa: ANN001
    lines = [f"{sim.level.icon} {sim.headline}"]
    if sim.pulled:
        lines.append("**Pulled:** " + ", ".join(f"`{n}`" for n in sim.pulled[:12]))
    if sim.blocked:
        lines.append(
            "**Out of reach:** "
            + ", ".join(f"`{n}`" for n, _ in sim.blocked[:8])
            + ". Move my role above these."
        )
    if sim.mute:
        lines.append(f"**Mute:** {sim.mute}")
    lines.append("*Nothing was changed.*")
    return "\n".join(lines)
