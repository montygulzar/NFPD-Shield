"""Alerts: compact embeds, owner pings, buttons, and graceful degradation."""

from __future__ import annotations

import discord

from shield import ui
from shield.constants import ActionKey, EnforcementStatus, ResponseAction
from shield.events.notifier import build_alert
from shield.views import QuarantineButton
from tests.conftest import (
    ATTACKER,
    MOD,
    OWNER_A,
    build_guild,
    enable_guild,
    make_http_error,
    perms,
    quarantine_attacker,
)

LOG = 101  # offset from the guild id


def alert(**kw):  # noqa: ANN003, ANN201
    base = dict(
        action=ActionKey.CHANNEL_DELETE,
        decision_code="enforce",
        response=ResponseAction.QUARANTINE,
        dry_run=False,
        actor_id=ATTACKER,
        actor=None,
        reason="r",
        evidence={"window_count": 2, "window_seconds": 15},
        enforcement={
            "status": EnforcementStatus.SUCCEEDED.value,
            "summary": "pulled 2 role(s), applied the Quarantined role and muted them",
            "residual_risk": False,
        },
        target_label="#general",
        incident_id=12,
        via_bot_id=None,
    )
    base.update(kw)
    return build_alert(**base)


# -- build_alert (pure) -------------------------------------------------
def test_quarantine_alert_layout():
    a = alert()
    assert a.embed.author.name.endswith("Quarantined")
    assert a.embed.colour.value == ui.DANGER
    fields = {f.name: f.value for f in a.embed.fields}
    assert fields["What"] == "Channel deleted  •  2 in 15s"
    assert fields["Target"] == "#general"
    assert "pulled 2 role(s)" in fields["Action"]
    assert a.embed.footer.text.startswith("Incident #12")
    assert a.ping_owner and a.quarantined_member_id == ATTACKER and a.dm_member


def test_alert_names_the_mod_bot_it_came_through():
    a = alert(via_bot_id=777)
    assert {f.name: f.value for f in a.embed.fields}["Via"] == "<@777>"


def test_incomplete_containment_is_called_out():
    a = alert(enforcement={
        "status": EnforcementStatus.PARTIAL.value, "summary": "pulled 1 role(s)",
        "residual_risk": True,
    })
    assert any("Incomplete" in f.name for f in a.embed.fields)


def test_failed_quarantine_is_loud_and_has_no_buttons():
    a = alert(enforcement={"status": EnforcementStatus.FAILED.value, "summary": "Discord said no"})
    assert a.embed.author.name.endswith("Couldn't quarantine")
    assert a.ping_owner and a.quarantined_member_id is None and not a.dm_member


def test_a_repeat_hit_on_someone_already_held_posts_nothing():
    assert alert(enforcement={
        "status": EnforcementStatus.SKIPPED.value, "summary": "already quarantined",
    }) is None


def test_only_serious_responses_ping_the_owner():
    assert alert().ping_owner
    assert not alert(response=ResponseAction.TIMEOUT, decision_code="enforce").ping_owner
    assert alert(response=ResponseAction.RAID_MODE, action=ActionKey.JOIN_FLOOD).ping_owner
    assert alert(response=ResponseAction.LOCKDOWN).ping_owner


def test_could_not_stop_them_pings_and_explains():
    a = alert(decision_code="enforcement_blocked", reason="they outrank me")
    assert a.embed.author.name.endswith("I couldn't stop them")
    assert a.ping_owner and "they outrank me" in a.embed.description


def test_dry_run_and_owner_alerts_never_ping_or_show_buttons():
    for code in ("dry_run", "alert_only_mode", "owner_alert_only", "unconfirmed_actor"):
        a = alert(decision_code=code, dry_run=code in {"dry_run", "alert_only_mode"})
        assert not a.ping_owner and a.quarantined_member_id is None, code


def test_every_alert_has_a_plain_text_twin():
    a = alert()
    assert "Quarantined" in a.text and len(a.text) < 2000


# -- delivery -----------------------------------------------------------
async def test_a_real_nuke_posts_one_embed_pings_the_owner_and_attaches_buttons(harness):  # noqa: ANN001
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild, log_channel_id=guild.id + LOG)
    await quarantine_attacker(harness, guild)

    sent = guild.get_channel(guild.id + LOG).sent_full
    assert len(sent) == 1
    assert sent[0]["content"] == f"<@{OWNER_A}>", "embed mentions don't notify; content does"
    assert sent[0]["embed"].author.name.endswith("Quarantined")
    ids = [item.custom_id for item in sent[0]["view"].children]
    assert ids == [f"shield:q:{a}:{ATTACKER}" for a in ("release", "trust", "keep")]
    assert all(isinstance(item, QuarantineButton) for item in sent[0]["view"].children)


async def test_the_quarantined_member_is_told_why(harness):  # noqa: ANN001
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild, log_channel_id=guild.id + LOG)
    await quarantine_attacker(harness, guild)
    dms = guild.members[ATTACKER].dms
    assert len(dms) == 1
    assert "quarantined" in dms[0].title.lower() and "contact the server owner" in dms[0].description


async def test_closed_dms_do_not_break_the_alert(harness):  # noqa: ANN001
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild, log_channel_id=guild.id + LOG)
    guild.members[ATTACKER].fail_dm = make_http_error(403)
    await quarantine_attacker(harness, guild)
    assert guild.get_channel(guild.id + LOG).sent_full, "the alert still posted"
    assert guild.members[ATTACKER].dms == []


async def test_alert_degrades_to_plain_text_without_embed_links(harness):  # noqa: ANN001
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild, log_channel_id=guild.id + LOG)
    guild.get_channel(guild.id + LOG).bot_permissions = perms(send_messages=True)
    await quarantine_attacker(harness, guild)

    sent = guild.get_channel(guild.id + LOG).sent_full[0]
    assert sent["embed"] is None, "can't embed, so send text rather than losing the alert"
    assert "Quarantined" in sent["content"] and f"<@{OWNER_A}>" in sent["content"]


async def test_an_uncached_log_channel_is_fetched_not_lost(harness):  # noqa: ANN001
    """get_channel only reads the cache, which is empty after a reconnect."""
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild, log_channel_id=guild.id + LOG)
    guild.uncached_channel_ids.add(guild.id + LOG)
    await quarantine_attacker(harness, guild)
    assert guild.get_channel(guild.id + LOG) is None
    assert len(next(c for c in guild.channels if c.id == guild.id + LOG).sent_full) == 1


async def test_a_deleted_log_channel_is_survived(harness):  # noqa: ANN001
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild, log_channel_id=guild.id + 9999)  # does not exist
    await quarantine_attacker(harness, guild)
    assert guild.members[ATTACKER].removed_roles, "enforcement doesn't depend on the log channel"


async def test_no_log_channel_means_no_alert_but_still_enforcement(harness):  # noqa: ANN001
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild)
    await quarantine_attacker(harness, guild)
    assert guild.members[ATTACKER].removed_roles
    assert all(c.sent_full == [] for c in guild.channels)


async def test_a_sample_alert_is_clearly_marked_and_changes_nothing(harness):  # noqa: ANN001
    guild = harness.register_guild(build_guild())
    channel = guild.get_channel(guild.id + LOG)
    ok, detail = await harness.notifier.send_test_alert(guild, channel.id)
    assert ok and "posted a test alert" in detail
    embed = channel.sent_full[0]["embed"]
    assert embed.author.name.endswith("Test alert")
    assert embed.footer.text.startswith("TEST")
    assert "No action was taken" in embed.description
    assert "view" not in channel.sent_full[0], "a test alert must not carry live buttons"


async def test_sample_alert_failure_modes_are_reported_not_raised(harness):  # noqa: ANN001
    guild = harness.register_guild(build_guild())
    assert await harness.notifier.send_test_alert(guild, None) == (False, "no log channel is set")
    ok, detail = await harness.notifier.send_test_alert(guild, guild.id + 9999)
    assert not ok and "can't find or see" in detail

    channel = guild.get_channel(guild.id + LOG)

    async def refuse(*a, **k):  # noqa: ANN002, ANN003, ANN202
        raise discord.Forbidden(type("R", (), {"status": 403, "reason": "x", "headers": {}})(), "no")

    channel.send = refuse
    ok, detail = await harness.notifier.send_test_alert(guild, channel.id)
    assert not ok and "can't post there" in detail


async def test_other_members_actions_never_ping_for_a_timeout(harness):  # noqa: ANN001
    """Spam timeouts are routine; they must not wake the owner."""
    from datetime import datetime, timezone

    from shield.constants import Confidence, EventSource
    from shield.events.normalize import NormalizedEvent

    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild, log_channel_id=guild.id + LOG)
    channel = guild.get_channel(guild.id + 100)
    for i in range(6):
        await harness.pipeline.handle(
            NormalizedEvent(
                guild_id=guild.id, action_key=ActionKey.MESSAGE_SPAM, source=EventSource.GATEWAY,
                occurred_at=datetime.now(tz=timezone.utc), actor_id=MOD,
                actor_confidence=Confidence.CONFIRMED, target_id=9000 + i, channel_id=channel.id,
            ),
            guild,
        )
    sent = guild.get_channel(guild.id + LOG).sent_full
    assert len(sent) == 1 and sent[0]["content"] is None
    assert sent[0]["embed"].author.name.endswith("Timed out")
