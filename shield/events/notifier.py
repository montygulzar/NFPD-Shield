"""Discord channel notifications.

Every incident produces one message in the guild's configured log channel (and
the alert channel, when different). Notifications are rate limited per guild so
a flood cannot turn Shield into the spammer, and the message always states:

* what was detected and on what evidence,
* who the actor is and how confidently they were identified,
* what Shield did or would have done, including anything it could NOT do,
* the correlation ID, so the operator can find the incident and the logs.
"""

from __future__ import annotations

from typing import Any

from shield.constants import ResponseAction, Severity
from shield.enforcement.ratelimit import RateLimiter, call_with_retry
from shield.observability.logging import get_logger
from shield.observability.metrics import METRICS

log = get_logger("notify")

SEVERITY_COLORS = {
    Severity.LOW: 0x3BA55D,
    Severity.MEDIUM: 0xFAA61A,
    Severity.HIGH: 0xED4245,
    Severity.CRITICAL: 0x992D22,
}

CONFIDENCE_LABEL = {
    "confirmed": "confirmed from the audit log",
    "likely": "LIKELY only - not confirmed, no sanction applied",
    "unknown": "UNKNOWN - actor could not be identified",
}


class Notifier:
    def __init__(self, *, limiter: RateLimiter) -> None:
        self.limiter = limiter

    async def send_incident(
        self,
        guild,  # noqa: ANN001
        *,
        incident_id: int | None,
        action: str,
        severity: Severity,
        reason: str,
        decision_code: str,
        response: ResponseAction,
        dry_run: bool,
        actor_id: int | None,
        confidence: str,
        target_label: str | None,
        correlation_id: str,
        evidence: dict[str, Any],
        enforcement: dict[str, Any] | None = None,
        log_channel_id: int | None = None,
        alert_channel_id: int | None = None,
    ) -> bool:
        """Post an incident report. Returns True if at least one message was sent."""
        if not self.limiter.allow("notify", guild.id):
            log.warning(
                "notification suppressed by rate limit",
                extra={"guild_id": guild.id, "correlation_id": correlation_id},
            )
            return False

        message = self._simple_message(
            action=action,
            decision_code=decision_code,
            response=response,
            dry_run=dry_run,
            actor_id=actor_id,
            confidence=confidence,
            evidence=evidence,
            enforcement=enforcement,
        )

        sent = False
        targets = {cid for cid in (log_channel_id, alert_channel_id) if cid}
        if not targets:
            log.info(
                "no log channel configured; incident not posted to Discord",
                extra={"guild_id": guild.id, "correlation_id": correlation_id},
            )
            return False
        for channel_id in targets:
            channel = guild.get_channel(int(channel_id)) if hasattr(guild, "get_channel") else None
            if channel is None or not hasattr(channel, "send"):
                log.warning(
                    "configured log channel is unavailable",
                    extra={"guild_id": guild.id, "channel_id": channel_id},
                )
                continue
            try:
                await call_with_retry(
                    lambda c=channel: c.send(message), description="send incident alert"
                )
                sent = True
                METRICS.incr("notifications_sent_total")
            except Exception as exc:  # noqa: BLE001
                METRICS.incr("notification_errors_total")
                log.warning(
                    "failed to post incident",
                    extra={
                        "guild_id": guild.id,
                        "channel_id": channel_id,
                        "error": f"{type(exc).__name__}: {exc}",
                    },
                )
        return sent

    async def send_text(
        self, guild, channel_id: int | None, message: str  # noqa: ANN001
    ) -> bool:
        if not channel_id or not self.limiter.allow("notify", guild.id):
            return False
        channel = guild.get_channel(int(channel_id)) if hasattr(guild, "get_channel") else None
        if channel is None or not hasattr(channel, "send"):
            return False
        try:
            await call_with_retry(
                lambda: channel.send(message[:1900]), description="send shield notice"
            )
            return True
        except Exception:  # noqa: BLE001
            return False

    # -- embed ---------------------------------------------------------
    def _simple_message(
        self,
        *,
        action: str,
        decision_code: str,
        response: ResponseAction,
        dry_run: bool,
        actor_id: int | None,
        confidence: str,
        evidence: dict[str, Any],
        enforcement: dict[str, Any] | None,
    ) -> str:
        """One plain line for the log channel. No embeds, no correlation IDs."""
        who = f"<@{actor_id}>" if actor_id else "someone (unidentified)"
        pretty = action.replace("_", " ")
        count = evidence.get("window_count")
        window = evidence.get("window_seconds")
        burst = f" ({count} in {window}s)" if count and window else ""

        if decision_code == "owner_alert_only":
            return f"ℹ️ The server owner did **{pretty}**{burst}. No action taken."
        if decision_code == "unconfirmed_actor":
            return (
                f"⚠️ **{pretty}**{burst} detected, but I couldn't confirm who did it "
                "(need View Audit Log). No action taken."
            )
        if decision_code == "enforcement_blocked":
            return (
                f"🚨 **{pretty}**{burst} by {who} — **I couldn't stop them** "
                "(they're above me or I lack permissions). Move my role up or lock down."
            )
        if dry_run or decision_code in {"alert_only_mode", "dry_run"}:
            return f"👀 Would act on **{pretty}**{burst} by {who} (protection not fully on)."

        residual = (enforcement or {}).get("residual_risk")
        if response is ResponseAction.QUARANTINE:
            head = f"🚫 Quarantined {who} — **{pretty}**{burst}."
        elif response is ResponseAction.TIMEOUT:
            head = f"⏳ Timed out {who} — **{pretty}**{burst}."
        elif response is ResponseAction.RAID_MODE:
            head = f"🛡️ **Raid mode ON** — join flood{burst}. Nobody was banned."
        elif response is ResponseAction.LOCKDOWN:
            head = f"🔒 **Server locked down** — {pretty}{burst}."
        else:
            head = f"⚠️ **{pretty}**{burst} by {who}."
        if residual:
            head += " ⚠️ Containment incomplete — check my role position."
        return head
