"""The simple (Wick-style) command surface and quarantine behaviour."""

from __future__ import annotations

import dataclasses
from datetime import datetime, timezone

import discord

from shield.commands.simple import QUARANTINE_ROLE_NAME, SimpleShield
from shield.constants import ActionKey, EventSource
from shield.db.repositories import UnitOfWork
from shield.events.normalize import NormalizedEvent
from tests.conftest import (
    ATTACKER,
    MOD,
    OWNER_A,
    CommandBot,
    FakeInteraction,
    FakeMember,
    audit_entry,
    build_guild,
    enable_guild,
    run_and_confirm,
)

OPERATOR = 1195765102725582968


def cog_and_bot(shield_config, db, harness, **cfg):  # noqa: ANN001, ANN201
    bot = CommandBot(dataclasses.replace(shield_config, **cfg), db, harness)
    return SimpleShield(bot), bot


async def test_setup_turns_everything_on_in_one_command(harness, shield_config):  # noqa: ANN001
    cog, bot = cog_and_bot(shield_config, harness.db, harness)
    guild = harness.register_guild(build_guild())
    mod_bot = FakeMember(id=700, name="NFPD Mod", bot=True, guild=guild)
    guild.members[700] = mod_bot
    log = guild.get_channel(guild.id + 101)

    inter = FakeInteraction(bot, guild, guild.members[OWNER_A])
    await type(cog).setup.callback(cog, inter, mod_bot, log)

    text = inter.text()
    assert "Protection is on" in text
    assert "Created the" in text
    async with harness.db.begin() as session:
        s = await UnitOfWork(session).guilds.get(guild.id)
    assert s.enabled and s.setup_complete and not s.dry_run and not s.paused
    assert s.mod_bot_id == 700
    assert s.log_channel_id == log.id
    assert s.quarantine_role_id is not None
    assert discord.utils.get(guild.roles, name=QUARANTINE_ROLE_NAME) is not None


async def test_setup_is_owner_only(harness, shield_config):  # noqa: ANN001
    cog, bot = cog_and_bot(shield_config, harness.db, harness)
    guild = harness.register_guild(build_guild())
    inter = FakeInteraction(bot, guild, guild.members[ATTACKER])  # admin, not owner
    await type(cog).setup.callback(cog, inter, None, None)
    assert "Not authorized" in inter.text()


async def test_setup_warns_about_missing_permissions(harness, shield_config):  # noqa: ANN001
    from tests.conftest import perms

    cog, bot = cog_and_bot(shield_config, harness.db, harness)
    guild = harness.register_guild(build_guild(bot_permissions=perms(send_messages=True)))
    inter = FakeInteraction(bot, guild, guild.members[OWNER_A])
    await type(cog).setup.callback(cog, inter, None, guild.get_channel(guild.id + 101))
    assert "missing permissions" in inter.text().lower()


async def test_trust_untrust_and_status_lists_them(harness, shield_config):  # noqa: ANN001
    cog, bot = cog_and_bot(shield_config, harness.db, harness)
    guild = harness.register_guild(build_guild())
    owner = guild.members[OWNER_A]

    add = FakeInteraction(bot, guild, owner)
    await type(cog).trust.callback(cog, add, guild.members[MOD], None)
    assert "Trusted" in add.text()

    listing = FakeInteraction(bot, guild, owner)
    await type(cog).status.callback(cog, listing)
    assert f"<@{MOD}>" in listing.text() and "Trusted (1)" in listing.text()

    rm = FakeInteraction(bot, guild, owner)
    await type(cog).untrust.callback(cog, rm, guild.members[MOD], None)
    assert "No longer trusted" in rm.text()


async def test_trust_refuses_everyone_and_requires_one_target(harness, shield_config):  # noqa: ANN001
    cog, bot = cog_and_bot(shield_config, harness.db, harness)
    guild = harness.register_guild(build_guild())
    owner = guild.members[OWNER_A]
    everyone = next(r for r in guild.roles if r.is_default())

    one = FakeInteraction(bot, guild, owner)
    await type(cog).trust.callback(cog, one, guild.members[MOD], everyone)
    assert "exactly one" in one.text()

    ev = FakeInteraction(bot, guild, owner)
    await type(cog).trust.callback(cog, ev, None, everyone)
    assert "everyone" in ev.text().lower()


async def test_trusting_an_attacker_stops_the_quarantine(harness, shield_config):  # noqa: ANN001
    cog, bot = cog_and_bot(shield_config, harness.db, harness)
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild)
    await type(cog).trust.callback(
        cog, FakeInteraction(bot, guild, guild.members[OWNER_A]), guild.members[ATTACKER], None
    )
    guild.audit_entries.append(
        audit_entry(entry_id=1, actor_id=ATTACKER, target_id=500,
                    action=discord.AuditLogAction.channel_delete, age_seconds=0.1)
    )
    result = await harness.pipeline.handle(
        NormalizedEvent(guild_id=guild.id, action_key=ActionKey.CHANNEL_DELETE,
                        source=EventSource.GATEWAY, occurred_at=datetime.now(tz=timezone.utc),
                        target_type="channel", target_id=500),
        guild,
    )
    assert result.code == "trusted"
    assert guild.members[ATTACKER].removed_roles == []


async def quarantine_someone(harness, guild):  # noqa: ANN001, ANN201
    """Drive a nuke so ATTACKER gets quarantined; returns nothing."""
    qrole = await guild.create_role(name=QUARANTINE_ROLE_NAME)
    async with harness.db.begin() as session:
        await UnitOfWork(session).guilds.update(guild.id, quarantine_role_id=int(qrole.id))
    harness.pipeline.state_cache.invalidate(guild.id)
    guild.audit_entries.append(
        audit_entry(entry_id=5, actor_id=ATTACKER, target_id=555,
                    action=discord.AuditLogAction.channel_delete, age_seconds=0.1)
    )
    await harness.pipeline.handle(
        NormalizedEvent(guild_id=guild.id, action_key=ActionKey.CHANNEL_DELETE,
                        source=EventSource.GATEWAY, occurred_at=datetime.now(tz=timezone.utc),
                        target_type="channel", target_id=555),
        guild,
    )
    return qrole


async def test_quarantine_strips_roles_and_applies_the_role(harness, shield_config):  # noqa: ANN001
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild, log_channel_id=guild.id + 101)
    qrole = await quarantine_someone(harness, guild)
    attacker = guild.members[ATTACKER]
    assert attacker.removed_roles, "roles were pulled"
    assert {r.name for r in attacker.roles} == {"@everyone", QUARANTINE_ROLE_NAME}
    assert qrole in attacker.roles
    alert = guild.get_channel(guild.id + 101).sent[0]
    assert "Quarantined" in alert.author.name
    assert "Channel deleted" in alert.fields[1].value, "what happened, with the burst"
    assert f"<@{ATTACKER}>" in alert.fields[0].value, "who, as a mention plus id"


async def test_release_restores_the_roles(harness, shield_config):  # noqa: ANN001
    cog, bot = cog_and_bot(shield_config, harness.db, harness)
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild)
    qrole = await quarantine_someone(harness, guild)
    attacker = guild.members[ATTACKER]
    assert "Admin" not in {r.name for r in attacker.roles}

    inter = FakeInteraction(bot, guild, guild.members[OWNER_A])
    await type(cog).release.callback(cog, inter, attacker)
    assert "Released" in inter.text()
    names = {r.name for r in attacker.roles}
    assert "Admin" in names and "Blue" in names, "original roles came back"
    assert qrole not in attacker.roles, "quarantine role removed"


async def test_panic_and_calm(harness, shield_config):  # noqa: ANN001
    cog, bot = cog_and_bot(shield_config, harness.db, harness)
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild)
    channel = guild.get_channel(guild.id + 100)
    channel.slowmode_delay = 0

    p = FakeInteraction(bot, guild, guild.members[OWNER_A])
    await run_and_confirm(type(cog).panic.callback(cog, p), p)
    assert "locked down" in p.text().lower()
    assert guild.verification_level is discord.VerificationLevel.highest

    c = FakeInteraction(bot, guild, guild.members[OWNER_A])
    await type(cog).calm.callback(cog, c)
    assert "lifted" in c.text().lower()
    assert guild.verification_level is discord.VerificationLevel.low


async def test_off_and_on(harness, shield_config):  # noqa: ANN001
    cog, bot = cog_and_bot(shield_config, harness.db, harness)
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild)
    async with harness.db.begin() as session:
        await UnitOfWork(session).guilds.update(guild.id, setup_complete=True)

    off = FakeInteraction(bot, guild, guild.members[OWNER_A])
    await run_and_confirm(type(cog).off.callback(cog, off), off)
    assert "Paused" in off.text()
    async with harness.db.begin() as session:
        assert (await UnitOfWork(session).guilds.get(guild.id)).paused is True

    on = FakeInteraction(bot, guild, guild.members[OWNER_A])
    await type(cog).on.callback(cog, on)
    assert "resumed" in on.text().lower()
    async with harness.db.begin() as session:
        assert (await UnitOfWork(session).guilds.get(guild.id)).paused is False


async def test_status_reports_state(harness, shield_config):  # noqa: ANN001
    cog, bot = cog_and_bot(shield_config, harness.db, harness)
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild, log_channel_id=guild.id + 101)
    async with harness.db.begin() as session:
        await UnitOfWork(session).guilds.update(guild.id, setup_complete=True, mod_bot_id=700)
    inter = FakeInteraction(bot, guild, guild.members[OWNER_A])
    await type(cog).status.callback(cog, inter)
    text = inter.text()
    assert "On" in text and "<@700>" in text


async def test_operator_full_authority_can_run_setup(harness, shield_config):  # noqa: ANN001
    cog, bot = cog_and_bot(
        shield_config, harness.db, harness,
        operator_ids=frozenset({OPERATOR}), operator_full_authority=True,
    )
    guild = harness.register_guild(build_guild())
    operator = FakeMember(id=OPERATOR, name="BotOwner", guild=guild)
    guild.members[OPERATOR] = operator
    inter = FakeInteraction(bot, guild, operator)
    await type(cog).setup.callback(cog, inter, None, guild.get_channel(guild.id + 101))
    assert "Protection is on" in inter.text()


async def test_operator_without_full_authority_cannot_run_setup(harness, shield_config):  # noqa: ANN001
    cog, bot = cog_and_bot(
        shield_config, harness.db, harness, operator_ids=frozenset({OPERATOR})
    )
    guild = harness.register_guild(build_guild())
    operator = FakeMember(id=OPERATOR, name="BotOwner", guild=guild)
    guild.members[OPERATOR] = operator
    inter = FakeInteraction(bot, guild, operator)
    await type(cog).setup.callback(cog, inter, None, None)
    assert "Not authorized" in inter.text()
