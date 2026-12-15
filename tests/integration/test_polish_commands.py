"""test, help, sensitivity, incidents, restore, release --trust, and cancel paths."""

from __future__ import annotations

import dataclasses

import discord
from discord import app_commands

from shield import ui
from shield.commands.simple import SimpleShield
from shield.constants import SnapshotKind
from shield.db.repositories import UnitOfWork
from shield.sensitivity import detect_level
from tests.conftest import (
    ATTACKER,
    MOD,
    OWNER_A,
    CommandBot,
    FakeInteraction,
    build_guild,
    enable_guild,
    quarantine_attacker,
    run_and_confirm,
)

LOG = 101


async def make(harness, shield_config, *, log=True):  # noqa: ANN001, ANN201
    bot = CommandBot(dataclasses.replace(shield_config), harness.db, harness)
    cog = SimpleShield(bot)
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild, log_channel_id=guild.id + LOG if log else None)
    return cog, bot, guild


def owner(bot, guild):  # noqa: ANN001, ANN201
    return FakeInteraction(bot, guild, guild.members[OWNER_A])


def triples(rows):  # noqa: ANN001, ANN201
    return [(p.action_key, p.threshold_count, p.window_seconds) for p in rows]


def embed_of(inter):  # noqa: ANN001, ANN201
    for message in reversed(inter.replies):
        if message.get("embed") is not None:
            return message["embed"]
        if message.get("embeds"):
            return message["embeds"][0]
    raise AssertionError("no embed was sent")


# -- /shield test --------------------------------------------------------
async def test_test_runs_checks_and_posts_a_sample_alert(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    inter = owner(bot, guild)
    await type(cog).test.callback(cog, inter, None)
    assert inter.response.deferred
    assert "Test alert" in guild.get_channel(guild.id + LOG).sent_full[0]["embed"].author.name
    assert "Sample alert" in inter.text() or "alert" in inter.text().lower()


async def test_test_changes_nothing_and_writes_no_incident(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    member = guild.members[ATTACKER]
    roles_before = list(member.roles)
    inter = owner(bot, guild)
    await type(cog).test.callback(cog, inter, member)
    assert member.roles == roles_before and member.timed_out_until is None
    async with harness.db.begin() as session:
        assert list(await UnitOfWork(session).incidents.list_recent(guild.id, limit=5)) == []


async def test_test_with_a_member_previews_exactly_what_quarantine_would_do(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    inter = owner(bot, guild)
    await type(cog).test.callback(cog, inter, guild.members[ATTACKER])
    text = inter.text()
    assert "Admin" in text and "would" in text.lower()


async def test_test_reports_a_missing_log_channel_as_a_problem(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config, log=False)
    inter = owner(bot, guild)
    await type(cog).test.callback(cog, inter, None)
    assert embed_of(inter).colour.value in (ui.DANGER, ui.WARNING)
    assert "log" in inter.text().lower()


async def test_test_is_owner_only(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    inter = FakeInteraction(bot, guild, guild.members[ATTACKER])
    await type(cog).test.callback(cog, inter, None)
    assert "server owner" in inter.text()
    assert guild.get_channel(guild.id + LOG).sent_full == []


# -- /shield help ----------------------------------------------------------
async def test_help_lists_every_registered_command(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    inter = owner(bot, guild)
    await type(cog).help.callback(cog, inter)
    text = inter.text()
    names = {c.name for c in cog.__cog_app_commands__}
    missing = {n for n in names if n != "help" and n not in text}
    assert not missing, f"help forgot: {missing}"


async def test_help_uses_clickable_mentions_once_ids_are_known(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    bot.app_command_ids = {"shield": 4242}
    inter = owner(bot, guild)
    await type(cog).help.callback(cog, inter)
    assert "</shield setup:4242>" in inter.text()


# -- /shield sensitivity ----------------------------------------------------
async def test_sensitivity_shows_then_sets_and_status_agrees(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    show = owner(bot, guild)
    await type(cog).sensitivity.callback(cog, show, None)
    assert "normal" in show.text().lower()

    setter = owner(bot, guild)
    await type(cog).sensitivity.callback(cog, setter, app_commands.Choice(name="strict", value="strict"))
    assert "strict" in setter.text().lower()
    async with harness.db.begin() as session:
        rows = await UnitOfWork(session).policies.list_for_guild(guild.id)
    assert detect_level(triples(rows)) == "strict"

    status = owner(bot, guild)
    await type(cog).status.callback(cog, status)
    assert "strict" in status.text().lower()


async def test_sensitivity_is_owner_only_and_changes_nothing(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    inter = FakeInteraction(bot, guild, guild.members[MOD])
    await type(cog).sensitivity.callback(cog, inter, app_commands.Choice(name="relaxed", value="relaxed"))
    assert "server owner" in inter.text()
    async with harness.db.begin() as session:
        rows = await UnitOfWork(session).policies.list_for_guild(guild.id)
    assert detect_level(triples(rows)) != "relaxed"


# -- /shield incidents ------------------------------------------------------
async def test_incidents_empty_state_points_at_test(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    inter = owner(bot, guild)
    await type(cog).incidents.callback(cog, inter)
    assert "No incidents yet" in inter.text()


async def test_incidents_lists_a_real_one_with_who_and_outcome(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    await quarantine_attacker(harness, guild)
    inter = owner(bot, guild)
    await type(cog).incidents.callback(cog, inter)
    field = embed_of(inter).fields[0]
    assert f"<@{ATTACKER}>" in field.value and "Channel" in field.name


async def test_incidents_paginates_after_five(harness, shield_config):  # noqa: ANN001
    from datetime import datetime, timezone

    from shield.constants import ActionKey, Confidence, ResponseAction, Severity, ShieldMode

    cog, bot, guild = await make(harness, shield_config)
    async with harness.db.begin() as session:
        for i in range(7):
            await UnitOfWork(session).incidents.create(
                guild_id=guild.id, correlation_id=f"c{i}", action_key=ActionKey.CHANNEL_DELETE,
                actor_id=MOD, actor_confidence=Confidence.CONFIRMED, severity=Severity.HIGH,
                mode_at_detection=ShieldMode.ENFORCE, dry_run=False,
                detected_at=datetime.now(tz=timezone.utc), window_start=None, event_count=2,
                threshold_count=2, window_seconds=15, policy_version=1,
                response=ResponseAction.QUARANTINE, reason="test",
            )
    inter = owner(bot, guild)
    await type(cog).incidents.callback(cog, inter)
    first = inter.sent[0]
    assert isinstance(first["view"], ui.PagedView)
    assert len(first["embed"].fields) == 5
    assert "Page 1 of 2" in first["embed"].footer.text


# -- /shield release --------------------------------------------------------
async def test_release_with_trust_flag_trusts_them(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    await quarantine_attacker(harness, guild)
    inter = owner(bot, guild)
    await type(cog).release.callback(cog, inter, guild.members[ATTACKER], True)
    assert "now trusted" in inter.text()
    async with harness.db.begin() as session:
        trusted = await UnitOfWork(session).trust.list_for_guild(guild.id)
    assert any(t.entity_id == ATTACKER for t in trusted)


# -- confirmations ----------------------------------------------------------
async def test_cancelling_panic_leaves_everything_alone(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    inter = owner(bot, guild)
    await run_and_confirm(type(cog).panic.callback(cog, inter), inter, confirm=False)
    assert "Nothing" in inter.text() or "cancel" in inter.text().lower()
    async with harness.db.begin() as session:
        s = await UnitOfWork(session).guilds.get(guild.id)
    assert not s.paused


async def test_cancelling_off_keeps_protection_on(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    inter = owner(bot, guild)
    await run_and_confirm(type(cog).off.callback(cog, inter), inter, confirm=False)
    async with harness.db.begin() as session:
        assert (await UnitOfWork(session).guilds.get(guild.id)).enabled


async def test_only_the_person_who_asked_can_press_confirm(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    inter = owner(bot, guild)
    # Another admin tries to confirm the owner's /panic: refused, so the command
    # is left waiting and we cancel as the owner to let it finish.
    intruder = FakeInteraction(bot, guild, guild.members[ATTACKER])
    view = ui.ConfirmView(OWNER_A)
    assert not await view.interaction_check(intruder)
    assert "isn't for you" in intruder.text().lower() or intruder.replies
    assert await view.interaction_check(inter)


# -- /shield restore --------------------------------------------------------
async def test_restore_without_a_backup_says_so(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    inter = owner(bot, guild)
    await type(cog).restore.callback(cog, inter)
    assert "no backup yet" in inter.text().lower()


async def test_restore_with_nothing_missing_does_nothing(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    await bot.snapshots.capture(guild, kind=SnapshotKind.MANUAL, taken_by=OWNER_A)
    # The fake guild has no settings of its own; give it the ones the snapshot recorded
    # so the live server genuinely matches the backup.
    guild.verification_level = discord.VerificationLevel.low
    guild.explicit_content_filter = discord.ContentFilter.disabled
    guild.default_notifications = discord.NotificationLevel.only_mentions
    assert (await bot.snapshots.latest_valid(guild.id))[1]["guild"]["name"] == guild.name
    inter = owner(bot, guild)
    await type(cog).restore.callback(cog, inter)
    assert "Nothing to restore" in inter.text()


async def test_restore_cancel_recreates_nothing_and_confirm_does(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    await bot.snapshots.capture(guild, kind=SnapshotKind.MANUAL, taken_by=OWNER_A)
    gone = guild.get_channel(guild.id + 100)
    guild.channels.remove(gone)
    count = len(guild.channels)

    cancel = owner(bot, guild)
    await run_and_confirm(type(cog).restore.callback(cog, cancel), cancel, confirm=False)
    assert "Nothing restored" in cancel.text() and len(guild.channels) == count

    go = owner(bot, guild)
    await run_and_confirm(type(cog).restore.callback(cog, go), go, confirm=True)
    assert any(c.name == gone.name for c in guild.channels), go.text()


async def test_restore_is_owner_only(harness, shield_config):  # noqa: ANN001
    cog, bot, guild = await make(harness, shield_config)
    inter = FakeInteraction(bot, guild, guild.members[ATTACKER])
    await type(cog).restore.callback(cog, inter)
    assert "server owner" in inter.text()


async def test_a_lowered_setting_alone_is_enough_to_offer_a_restore(harness, shield_config):  # noqa: ANN001
    """A nuker who weakens verification should be undoable even if nothing was deleted."""
    cog, bot, guild = await make(harness, shield_config)
    guild.verification_level = discord.VerificationLevel.low
    guild.explicit_content_filter = discord.ContentFilter.disabled
    guild.default_notifications = discord.NotificationLevel.only_mentions
    await bot.snapshots.capture(guild, kind=SnapshotKind.MANUAL, taken_by=OWNER_A)
    guild.verification_level = discord.VerificationLevel.none
    inter = owner(bot, guild)
    await run_and_confirm(type(cog).restore.callback(cog, inter), inter, confirm=False)
    assert "verification_level back to low" in inter.text()
