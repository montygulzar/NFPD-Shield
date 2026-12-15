"""Releasing a quarantined member.

One code path, shared by ``/shield release`` and the Release buttons on an alert,
so the two can never drift apart. It undoes exactly what quarantine did: gives
back the roles Shield pulled (recorded in the enforcement step's ``before_state``),
removes the Quarantined role and lifts the timeout.

It never grants anything Shield could not have taken: roles that no longer exist,
are managed, or now sit at or above Shield are reported, not forced.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from shield.constants import TrustScope
from shield.db.repositories import UnitOfWork
from shield.enforcement.ratelimit import call_with_retry
from shield.observability.logging import get_logger

log = get_logger("release")


@dataclass(slots=True)
class ReleaseResult:
    member_found: bool = True
    had_record: bool = False
    restored: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    quarantine_role_removed: bool = False
    timeout_lifted: bool = False
    trusted: bool = False
    failed: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.member_found and not self.failed

    def summary(self) -> str:
        if not self.member_found:
            return "They are no longer in the server, so there is nothing to release."
        parts: list[str] = []
        if self.restored:
            parts.append(f"restored {len(self.restored)} role(s): " + ", ".join(self.restored))
        elif not self.had_record:
            parts.append("no quarantine on record, so no roles to restore")
        if self.quarantine_role_removed:
            parts.append("removed the Quarantined role")
        if self.timeout_lifted:
            parts.append("lifted the timeout")
        if self.trusted:
            parts.append("now trusted")
        if self.skipped:
            parts.append(f"could not restore: {', '.join(self.skipped)}")
        text = "; ".join(parts) or "nothing needed changing"
        if self.failed:
            text += "\n**Some changes failed:** " + ", ".join(self.failed)
        return text[:1800]


async def _find_member(guild, member_id: int):  # noqa: ANN001, ANN202
    member = guild.get_member(int(member_id)) if hasattr(guild, "get_member") else None
    if member is not None:
        return member
    fetch = getattr(guild, "fetch_member", None)
    if fetch is None:
        return None
    try:
        return await fetch(int(member_id))
    except Exception:  # noqa: BLE001 - left the guild, or lookup refused
        return None


async def release_member(
    bot,  # noqa: ANN001 - ShieldBot
    guild,  # noqa: ANN001
    member_id: int,
    *,
    moderator_id: int,
    trust: bool = False,
) -> ReleaseResult:
    """Undo a quarantine; optionally trust the member so it does not recur."""
    result = ReleaseResult()
    member = await _find_member(guild, member_id)
    if member is None:
        result.member_found = False
        return result

    async with bot.db.begin() as session:
        uow = UnitOfWork(session)
        settings = await uow.guilds.get(guild.id)
        record = await uow.enforcement.latest_quarantine_for_target(guild.id, int(member_id))
        if trust:
            await uow.guilds.ensure(guild.id)
            await uow.trust.add(
                guild.id,
                entity_type="user",
                entity_id=int(member_id),
                scopes=[TrustScope.ALL],
                added_by=int(moderator_id),
                reason="released from quarantine",
            )
            result.trusted = True
    quarantine_role_id = getattr(settings, "quarantine_role_id", None)
    before: dict[str, Any] = dict(getattr(record, "before_state", None) or {})
    result.had_record = record is not None

    me = getattr(guild, "me", None)
    bot_top = int(getattr(getattr(me, "top_role", None), "position", 0) or 0)
    to_add = []
    for raw_id in before.get("removed_role_ids", []):
        if quarantine_role_id and int(raw_id) == int(quarantine_role_id):
            continue
        role = guild.get_role(int(raw_id)) if hasattr(guild, "get_role") else None
        if role is None:
            result.skipped.append(f"<deleted role {raw_id}>")
        elif getattr(role, "managed", False) or int(getattr(role, "position", 0)) >= bot_top:
            result.skipped.append(role.name)
        else:
            to_add.append(role)

    reason = f"NFPD Shield: released by {moderator_id}"[:400]
    bot.selfguard.register(guild.id, "member_role_update", int(member_id))
    bot.selfguard.register(guild.id, "member_update", int(member_id))
    try:
        if to_add:
            await call_with_retry(
                lambda: member.add_roles(*to_add, reason=reason), description="restore roles"
            )
            result.restored = [r.name for r in to_add]
        qrole = guild.get_role(int(quarantine_role_id)) if quarantine_role_id else None
        if qrole is not None and qrole in getattr(member, "roles", ()):
            await call_with_retry(
                lambda: member.remove_roles(qrole, reason=reason),
                description="remove quarantine role",
            )
            result.quarantine_role_removed = True
        if getattr(member, "timed_out_until", None) is not None:
            await call_with_retry(
                lambda: member.timeout(None, reason=reason), description="lift timeout"
            )
            result.timeout_lifted = True
    except Exception as exc:  # noqa: BLE001
        result.failed.append(type(exc).__name__)
        log.warning(
            "release incomplete",
            extra={"guild_id": guild.id, "member_id": member_id, "error": str(exc)},
        )

    if trust:
        bot.pipeline.state_cache.invalidate(guild.id)
    return result
