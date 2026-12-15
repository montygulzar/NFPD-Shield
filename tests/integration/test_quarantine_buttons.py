"""Alert buttons and release: owner-only, persistent, and safe to double-press."""

from __future__ import annotations

import dataclasses
import re

from sqlalchemy import select

from shield.db.models import CommandAudit
from shield.db.repositories import UnitOfWork
from shield.enforcement.release import release_member
from shield.views import QuarantineButton, quarantine_view
from tests.conftest import (
    ATTACKER,
    MOD,
    OWNER_A,
    CommandBot,
    FakeInteraction,
    FakeRole,
    build_guild,
    enable_guild,
    quarantine_attacker,
)


async def setup(harness, shield_config):  # noqa: ANN001, ANN201
    bot = CommandBot(dataclasses.replace(shield_config), harness.db, harness)
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild, log_channel_id=guild.id + 101)
    qrole = await quarantine_attacker(harness, guild)
    return bot, guild, qrole


def press(bot, guild, who, action, member_id=ATTACKER):  # noqa: ANN001, ANN201
    inter = FakeInteraction(bot, guild, guild.members[who])
    alert = guild.get_channel(guild.id + 101).sent_full[0]["embed"]
    inter.message = type("M", (), {"embeds": [alert]})()
    return inter, QuarantineButton(action, member_id)


async def run_press(button, inter) -> bool:  # noqa: ANN001
    if not await button.interaction_check(inter):
        return False
    await button.callback(inter)
    return True


# -- the buttons themselves --------------------------------------------
def test_view_has_three_persistent_buttons_that_never_time_out():
    view = quarantine_view(42)
    assert view.timeout is None
    assert [b.custom_id for b in view.children] == [
        "shield:q:release:42", "shield:q:trust:42", "shield:q:keep:42",
    ]
    assert [b.item.label for b in view.children] == ["Release", "Release & trust", "Keep quarantined"]


def test_custom_id_round_trips_through_the_template():
    for action in ("release", "trust", "keep"):
        cid = QuarantineButton(action, 123456789012345678).item.custom_id
        match = QuarantineButton.__discord_ui_compiled_template__.fullmatch(cid)
        assert match and match["action"] == action and match["member"] == "123456789012345678"
    assert not QuarantineButton.__discord_ui_compiled_template__.fullmatch("shield:q:nuke:1")


async def test_release_button_restores_roles_and_resolves_the_alert(harness, shield_config):  # noqa: ANN001
    bot, guild, qrole = await setup(harness, shield_config)
    attacker = guild.members[ATTACKER]
    inter, button = press(bot, guild, OWNER_A, "release")
    assert await run_press(button, inter)

    assert {"Admin", "Blue"} <= {r.name for r in attacker.roles}
    assert qrole not in attacker.roles
    edit = inter.original_edits[0]
    assert edit["view"] is None, "buttons are removed once resolved"
    assert edit["embed"].fields[-1].name == "Resolved"
    assert f"<@{OWNER_A}>" in edit["embed"].fields[-1].value
    assert inter.sent[-1]["ephemeral"] is True
    assert inter.response.deferred


async def test_trust_button_releases_and_stops_it_happening_again(harness, shield_config):  # noqa: ANN001
    bot, guild, qrole = await setup(harness, shield_config)
    inter, button = press(bot, guild, OWNER_A, "trust")
    assert await run_press(button, inter)
    assert "Released and trusted" in inter.original_edits[0]["embed"].fields[-1].value

    async with harness.db.begin() as session:
        trusted = await UnitOfWork(session).trust.list_for_guild(guild.id)
    assert any(t.entity_id == ATTACKER and "all" in [str(getattr(s, "value", s)) for s in t.scopes] for t in trusted)


async def test_keep_button_changes_nothing_but_the_message(harness, shield_config):  # noqa: ANN001
    bot, guild, qrole = await setup(harness, shield_config)
    attacker = guild.members[ATTACKER]
    before = list(attacker.roles)
    inter, button = press(bot, guild, OWNER_A, "keep")
    assert await run_press(button, inter)
    assert attacker.roles == before and qrole in attacker.roles
    assert inter.original_edits[0]["view"] is None
    assert "stays quarantined" in inter.original_edits[0]["embed"].fields[-1].value


async def test_a_non_owner_cannot_release_even_an_admin_and_it_is_audited(harness, shield_config):  # noqa: ANN001
    bot, guild, qrole = await setup(harness, shield_config)
    attacker = guild.members[ATTACKER]
    for who in (MOD, ATTACKER):
        inter, button = press(bot, guild, who, "release")
        assert not await run_press(button, inter)
        assert "server owner" in inter.text()
        assert inter.original_edits == [], "a refusal must not touch the alert"
    assert qrole in attacker.roles, "the quarantined member can't free themselves"

    async with harness.db.begin() as session:
        rows = (await session.execute(select(CommandAudit))).scalars().all()
    denied = [r for r in rows if r.command == "shield alert release" and not r.allowed]
    assert {r.user_id for r in denied} == {MOD, ATTACKER}


async def test_pressing_release_twice_is_harmless(harness, shield_config):  # noqa: ANN001
    bot, guild, qrole = await setup(harness, shield_config)
    for _ in range(2):
        inter, button = press(bot, guild, OWNER_A, "release")
        assert await run_press(button, inter)
    names = [r.name for r in guild.members[ATTACKER].roles]
    assert names.count("Admin") == 1 and qrole not in guild.members[ATTACKER].roles


async def test_pressing_for_a_member_who_left_says_so(harness, shield_config):  # noqa: ANN001
    bot, guild, _ = await setup(harness, shield_config)
    del guild.members[ATTACKER]
    inter, button = press(bot, guild, OWNER_A, "release")
    assert await run_press(button, inter)
    assert "no longer in the server" in inter.text()


# -- release_member directly --------------------------------------------
async def test_release_skips_roles_that_are_gone_managed_or_above_shield(harness, shield_config):  # noqa: ANN001
    bot, guild, qrole = await setup(harness, shield_config)
    admin = next(r for r in guild.roles if r.name == "Admin")
    blue = next(r for r in guild.roles if r.name == "Blue")
    guild.roles.remove(blue)  # deleted while they were quarantined
    admin.position = 90  # now above Shield (50): can't hand it back

    result = await release_member(bot, guild, ATTACKER, moderator_id=OWNER_A)
    assert result.ok and result.quarantine_role_removed
    assert len(result.skipped) == 2
    names = {r.name for r in guild.members[ATTACKER].roles}
    assert "Admin" not in names and "Blue" not in names
    assert "could not restore" in result.summary()


async def test_release_lifts_the_timeout(harness, shield_config):  # noqa: ANN001
    bot, guild, _ = await setup(harness, shield_config)
    member = guild.members[ATTACKER]
    assert member.timed_out_until is not None, "quarantine muted them"
    result = await release_member(bot, guild, ATTACKER, moderator_id=OWNER_A)
    assert result.timeout_lifted and member.timed_out_until is None


async def test_release_with_no_record_still_removes_the_quarantine_role(harness, shield_config):  # noqa: ANN001
    bot = CommandBot(dataclasses.replace(shield_config), harness.db, harness)
    guild = harness.register_guild(build_guild())
    await enable_guild(harness.db, guild)
    qrole = FakeRole(id=guild.id + 700, name="Quarantined", position=5, guild=guild)
    guild.roles.append(qrole)
    member = guild.members[MOD]
    member.roles.append(qrole)
    async with harness.db.begin() as session:
        await UnitOfWork(session).guilds.update(guild.id, quarantine_role_id=int(qrole.id))
    result = await release_member(bot, guild, MOD, moderator_id=OWNER_A)
    assert result.quarantine_role_removed and not result.had_record
    assert "no quarantine on record" in result.summary()
    assert re.search("Quarantined", "".join(r.name for r in member.roles)) is None


# -- executor: mute and repeat ---------------------------------------------
async def test_quarantine_also_mutes_for_just_under_28_days(harness, shield_config):  # noqa: ANN001
    from datetime import datetime, timedelta, timezone

    bot, guild, _ = await setup(harness, shield_config)
    member = guild.members[ATTACKER]
    assert len(member.timeouts) == 1
    until, _reason = member.timeouts[0]
    left = until - datetime.now(tz=timezone.utc)
    assert timedelta(days=27, hours=23) < left < timedelta(days=28)


async def test_a_second_hit_on_a_quarantined_member_does_nothing_more(harness, shield_config):  # noqa: ANN001
    bot, guild, qrole = await setup(harness, shield_config)
    member = guild.members[ATTACKER]
    removed, timeouts, posts = len(member.removed_roles), len(member.timeouts), len(
        guild.get_channel(guild.id + 101).sent_full
    )
    await quarantine_attacker(harness, guild, entry_id=99, target_id=556)
    assert qrole in member.roles
    assert len(member.removed_roles) == removed and len(member.timeouts) == timeouts
    assert len(guild.get_channel(guild.id + 101).sent_full) == posts, "no alert spam"
