"""Alerts: one compact embed per incident, posted to the guild's log channel.

Design goals, taken from the NFPD Mod Bot's mod-log:

* **Compact.** An icon + title author line, the member's avatar, three or four
  fields. No correlation IDs or severities - the incident number in the footer is
  the handle (the full record is in the database and the logs).
* **Honest.** It says what Shield did, and loudly says when it could *not* stop
  someone, instead of implying containment.
* **Actionable.** A quarantine alert carries Release / Release & trust / Keep
  buttons (see :mod:`shield.views`) and pings the server owner. Embed mentions do
  not notify, so the ping lives in the message content.
* **Robust.** The channel is fetched from the API when it is not cached, and the
  alert degrades to plain text when Shield lacks Embed Links, so an alert is not
  silently lost to a permissions or cache problem.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import discord

from shield import ui
from shield.constants import ActionKey, EnforcementStatus, ResponseAction
from shield.enforcement.ratelimit import RateLimiter, call_with_retry
from shield.observability.logging import get_logger
from shield.observability.metrics import METRICS
from shield.views import quarantine_view

log = get_logger("notify")

#: Responses worth waking the owner for. Routine spam timeouts are not.
_PING_RESPONSES = frozenset(
    {ResponseAction.QUARANTINE, ResponseAction.RAID_MODE, ResponseAction.LOCKDOWN}
)


@dataclass(slots=True)
class Alert:
    """A rendered alert: an embed, its plain-text twin, and what to attach."""

    embed: discord.Embed
    text: str
    ping_owner: bool = False
    quarantined_member_id: int | None = None
    dm_member: bool = False


def _burst(evidence: dict[str, Any]) -> str:
    count, window = evidence.get("window_count"), evidence.get("window_seconds")
    return f"{count} in {window}s" if count and window else ""


def build_alert(
    *,
    action: ActionKey | str,
    decision_code: str,
    response: ResponseAction,
    dry_run: bool,
    actor_id: int | None,
    actor: discord.abc.User | None,
    reason: str,
    evidence: dict[str, Any],
    enforcement: dict[str, Any] | None,
    target_label: str | None,
    incident_id: int | None,
    via_bot_id: int | None = None,
) -> Alert | None:
    """Turn a decision into an alert. ``None`` means "nothing worth posting"."""
    style = ui.style_for(action)
    what = style.title
    burst = _burst(evidence)
    who = f"<@{actor_id}>" if actor_id else "someone"
    footer = f"Incident #{incident_id}" if incident_id else "not recorded"
    what_field = f"{what}" + (f"  •  {burst}" if burst else "")
    fields: list[tuple[str, str, bool]] = [("What", what_field, True)]
    if target_label:
        fields.append(("Target", target_label, True))
    if via_bot_id:
        fields.append(("Via", f"<@{via_bot_id}>", True))

    def make(title: str, colour: int, description: str, *, show_actor: bool = True, **kw: Any):  # noqa: ANN202
        embed = ui.incident_embed(
            action=action,
            title=title,
            color=colour,
            description=description,
            actor_id=actor_id if show_actor else None,
            actor=actor,
            fields=kw.pop("fields", fields),
            footer=footer,
        )
        text = f"{style.icon} **{title}** - {description}"
        return Alert(embed=embed, text=text[:1900], **kw)

    if decision_code == "owner_alert_only":
        return make(
            "Server owner activity",
            ui.MUTED,
            "The server owner did this. Shield never acts on the owner.",
        )
    if decision_code == "unconfirmed_actor":
        return make(
            "Couldn't tell who did it",
            ui.WARNING,
            "The audit log didn't say who, so I didn't act. "
            "Give me **View Audit Log** so I can.",
            show_actor=False,
        )
    if decision_code == "enforcement_blocked":
        return make(
            "I couldn't stop them",
            ui.DANGER,
            f"{who} did this but I can't act on them - they're above my role, or I'm "
            f"missing a permission. Move my role up, or use `/shield panic`.\n\n*{reason}*",
            ping_owner=True,
        )
    if dry_run or decision_code in {"alert_only_mode", "dry_run"}:
        return make(
            "Would have acted",
            ui.MUTED,
            "Protection isn't fully on, so nothing was changed. Run `/shield setup`.",
        )

    status = (enforcement or {}).get("status", "")
    summary = (enforcement or {}).get("summary", "")
    residual = bool((enforcement or {}).get("residual_risk"))
    done = status in {EnforcementStatus.SUCCEEDED.value, EnforcementStatus.PARTIAL.value}

    if response is ResponseAction.QUARANTINE:
        if status == EnforcementStatus.SKIPPED.value and "already quarantined" in summary:
            return None  # a repeat hit on someone already held; the first alert stands
        if not done:
            return make(
                "Couldn't quarantine",
                ui.DANGER,
                f"{who} tripped protection but quarantine didn't go through: {summary or status}",
                ping_owner=True,
            )
        alert = make(
            "Quarantined",
            ui.DANGER,
            f"{who} was caught and held. Their roles were pulled.",
            fields=[*fields, ("Action", summary or "quarantined", False)]
            + ([("⚠️ Incomplete", "Some roles are above mine; move my role up.", False)]
               if residual else []),
            ping_owner=True,
            quarantined_member_id=actor_id,
            dm_member=True,
        )
        return alert
    if response is ResponseAction.TIMEOUT:
        return make("Timed out", ui.WARNING, f"{who} was muted.")
    if response is ResponseAction.RAID_MODE:
        return make(
            "Raid mode on",
            ui.WARNING,
            "A flood of joins tripped protection. Verification and slowmode were raised "
            "for a while. **Nobody was banned.**",
            show_actor=False,
            ping_owner=True,
        )
    if response is ResponseAction.LOCKDOWN:
        return make(
            "Server locked down", ui.DANGER, "Use `/shield calm` to lift it.", ping_owner=True
        )
    return make("Alert", ui.WARNING, f"{who} did this.")


class Notifier:
    def __init__(self, *, limiter: RateLimiter) -> None:
        self.limiter = limiter

    # -- channels ------------------------------------------------------
    @staticmethod
    async def resolve_channel(guild, channel_id: int | None):  # noqa: ANN001, ANN205
        """The channel from cache, else fetched.

        ``guild.get_channel`` only reads the in-memory cache, which can be empty
        after a reconnect; without the fetch every alert would silently vanish.
        """
        if not channel_id:
            return None
        channel = guild.get_channel(int(channel_id)) if hasattr(guild, "get_channel") else None
        if channel is not None and hasattr(channel, "send"):
            return channel
        fetch = getattr(guild, "fetch_channel", None)
        if fetch is None:
            return None
        try:
            channel = await fetch(int(channel_id))
        except Exception as exc:  # noqa: BLE001 - deleted, or no access
            log.warning(
                "log channel is unavailable",
                extra={"guild_id": guild.id, "channel_id": channel_id, "error": type(exc).__name__},
            )
            return None
        return channel if hasattr(channel, "send") else None

    @staticmethod
    def _can_embed(guild, channel) -> bool:  # noqa: ANN001
        permissions_for = getattr(channel, "permissions_for", None)
        me = getattr(guild, "me", None)
        if not callable(permissions_for) or me is None:
            return True
        try:
            perms = permissions_for(me)
        except Exception:  # noqa: BLE001
            return True
        return bool(getattr(perms, "embed_links", True) or getattr(perms, "administrator", False))

    # -- incidents -----------------------------------------------------
    async def send_incident(
        self,
        guild,  # noqa: ANN001
        *,
        incident_id: int | None,
        action: str,
        reason: str,
        decision_code: str,
        response: ResponseAction,
        dry_run: bool,
        actor_id: int | None,
        target_label: str | None,
        evidence: dict[str, Any],
        enforcement: dict[str, Any] | None = None,
        log_channel_id: int | None = None,
        alert_channel_id: int | None = None,
        via_bot_id: int | None = None,
        **_ignored: Any,
    ) -> bool:
        """Post an incident. Returns True if at least one message was sent."""
        actor = guild.get_member(int(actor_id)) if actor_id and hasattr(guild, "get_member") else None
        alert = build_alert(
            action=action,
            decision_code=decision_code,
            response=response,
            dry_run=dry_run,
            actor_id=actor_id,
            actor=actor,
            reason=reason,
            evidence=evidence,
            enforcement=enforcement,
            target_label=target_label,
            incident_id=incident_id,
            via_bot_id=via_bot_id,
        )
        if alert is None:
            return False
        if not self.limiter.allow("notify", guild.id):
            log.warning("alert suppressed by rate limit", extra={"guild_id": guild.id})
            return False

        channel_ids = list(dict.fromkeys(c for c in (log_channel_id, alert_channel_id) if c))
        if not channel_ids:
            log.info("no log channel set; alert not posted", extra={"guild_id": guild.id})
            return False

        content = (
            f"<@{guild.owner_id}>" if alert.ping_owner and getattr(guild, "owner_id", None) else None
        )
        sent = False
        for channel_id in channel_ids:
            channel = await self.resolve_channel(guild, channel_id)
            if channel is None:
                continue
            view = quarantine_view(alert.quarantined_member_id) if alert.quarantined_member_id else None
            try:
                if self._can_embed(guild, channel):
                    kwargs: dict[str, Any] = {"embed": alert.embed}
                    if content:
                        kwargs["content"] = content
                    if view is not None:
                        kwargs["view"] = view
                    await call_with_retry(
                        lambda c=channel, k=kwargs: c.send(**k), description="send alert"
                    )
                else:
                    text = f"{content} {alert.text}" if content else alert.text
                    await call_with_retry(
                        lambda c=channel, t=text: c.send(t), description="send plain alert"
                    )
                sent = True
                METRICS.incr("notifications_sent_total")
            except Exception as exc:  # noqa: BLE001
                METRICS.incr("notification_errors_total")
                log.warning(
                    "failed to post alert",
                    extra={
                        "guild_id": guild.id,
                        "channel_id": channel_id,
                        "error": f"{type(exc).__name__}: {exc}",
                    },
                )
        if alert.dm_member and actor is not None:
            await self._dm_quarantined(guild, actor, action)
        return sent

    @staticmethod
    async def _dm_quarantined(guild, member, action) -> None:  # noqa: ANN001
        """Tell the member why, so a false positive isn't a mystery. Best effort."""
        embed = ui.base_embed(
            f"{ui.style_for(action).icon}  You were quarantined in {guild.name}",
            ui.DANGER,
            f"Protection flagged **{ui.style_for(action).title.lower()}** from your account, "
            "so your roles were removed and you were muted.\n\n"
            "If this was a mistake, contact the server owner.",
        )
        try:
            await member.send(embed=embed)
        except Exception:  # noqa: BLE001 - DMs closed, or the member is gone
            pass

    # -- test ----------------------------------------------------------
    async def send_test_alert(self, guild, channel_id: int | None) -> tuple[bool, str]:  # noqa: ANN001
        """Post a clearly-marked sample alert; report whether it really arrived."""
        if not channel_id:
            return False, "no log channel is set"
        channel = await self.resolve_channel(guild, channel_id)
        if channel is None:
            return False, "I can't find or see that channel"
        embed = ui.incident_embed(
            action=ActionKey.CHANNEL_DELETE,
            title="Test alert",
            color=ui.NEUTRAL,
            description="This is what an alert looks like. **No action was taken.**",
            fields=[
                ("What", "Channel deleted  •  2 in 15s", True),
                ("Action", "pulled 3 roles, applied Quarantined, muted", False),
            ],
            footer="TEST",
        )
        try:
            if self._can_embed(guild, channel):
                await channel.send(embed=embed)
            else:
                await channel.send(f"\U0001F9EA **Test alert** - {embed.description}")
        except discord.Forbidden:
            return False, "I can't post there (need View Channel and Send Messages)"
        except Exception as exc:  # noqa: BLE001
            return False, f"posting failed ({type(exc).__name__})"
        mention = getattr(channel, "mention", f"<#{channel_id}>")
        plain = "" if self._can_embed(guild, channel) else " (plain text: I lack Embed Links)"
        return True, f"posted a test alert in {mention}{plain}"

    # -- plain notices -------------------------------------------------
    async def send_text(
        self, guild, channel_id: int | None, message: str  # noqa: ANN001
    ) -> bool:
        if not channel_id or not self.limiter.allow("notify", guild.id):
            return False
        channel = await self.resolve_channel(guild, channel_id)
        if channel is None:
            return False
        try:
            await call_with_retry(
                lambda: channel.send(message[:1900]), description="send shield notice"
            )
            return True
        except Exception:  # noqa: BLE001
            return False
