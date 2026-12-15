"""The checks behind /shield test, and the quarantine simulation."""

from __future__ import annotations

import types

import discord

from shield.diagnostics import (
    Level,
    check_hierarchy,
    check_intents,
    check_mod_bot,
    check_permissions,
    check_protection,
    check_quarantine_role,
    dangerous_roles_above,
    render_simulation,
    simulate_quarantine,
    tally,
)
from shield.policies.trust import TrustDecision
from tests.conftest import (
    ATTACKER,
    MOD,
    OWNER_A,
    FakeMember,
    FakeRole,
    build_guild,
    perms,
)

NOT_TRUSTED = TrustDecision(False, "none")


def settings(**kw):  # noqa: ANN003, ANN201
    base = dict(
        quarantine_role_id=None, mod_bot_id=None, setup_complete=True, paused=False,
        enabled=True, log_channel_id=None,
    )
    base.update(kw)
    return types.SimpleNamespace(**base)


def by_name(checks, name):  # noqa: ANN001, ANN201
    return next(c for c in checks if c.name == name)


# -- permissions -------------------------------------------------------
def test_full_permissions_all_pass():
    checks = check_permissions(build_guild())
    assert all(c.level is Level.OK for c in checks)


def test_missing_view_audit_log_is_a_failure_with_the_reason():
    guild = build_guild(bot_permissions=perms(manage_roles=True, moderate_members=True))
    check = by_name(check_permissions(guild), "View Audit Log")
    assert check.level is Level.FAIL
    assert "never act" in check.detail, "explains the consequence, not just the gap"


def test_optional_permissions_are_only_warnings():
    guild = build_guild(bot_permissions=perms(view_audit_log=True, manage_roles=True))
    checks = {c.name: c.level for c in check_permissions(guild)}
    assert checks["View Audit Log"] is Level.OK and checks["Manage Roles"] is Level.OK
    assert checks["Moderate Members"] is Level.WARN and checks["Manage Server"] is Level.WARN


def test_administrator_satisfies_every_permission():
    guild = build_guild(bot_permissions=perms(administrator=True))
    assert all(c.level is Level.OK for c in check_permissions(guild))


# -- hierarchy ---------------------------------------------------------
def test_hierarchy_ok_when_shield_is_on_top():
    assert check_hierarchy(build_guild()).level is Level.OK


def test_powerful_role_above_shield_is_flagged_with_its_name():
    guild = build_guild()
    guild.roles.append(FakeRole(
        id=guild.id + 700, name="Founder", position=200,
        permissions=perms(administrator=True), guild=guild,
    ))
    check = check_hierarchy(guild)
    assert check.level is Level.WARN and "Founder" in check.detail


def test_harmless_and_managed_roles_above_shield_are_not_flagged():
    guild = build_guild()
    guild.roles.append(FakeRole(id=guild.id + 701, name="Cosmetic", position=200, guild=guild))
    guild.roles.append(FakeRole(
        id=guild.id + 702, name="OtherBot", position=201, managed=True,
        permissions=perms(administrator=True), guild=guild,
    ))
    assert dangerous_roles_above(guild) == []


# -- quarantine role ---------------------------------------------------
def test_missing_quarantine_role_is_a_failure():
    assert check_quarantine_role(build_guild(), settings()).level is Level.FAIL


def test_quarantine_role_above_shield_cannot_be_assigned():
    guild = build_guild()
    high = FakeRole(id=guild.id + 710, name="Quarantined", position=300, guild=guild)
    guild.roles.append(high)
    check = check_quarantine_role(guild, settings(quarantine_role_id=high.id))
    assert check.level is Level.FAIL and "above my role" in check.detail


def test_quarantine_role_with_permissions_warns():
    guild = build_guild()
    role = FakeRole(
        id=guild.id + 711, name="Quarantined", position=1,
        permissions=perms(send_messages=True), guild=guild,
    )
    guild.roles.append(role)
    check = check_quarantine_role(guild, settings(quarantine_role_id=role.id))
    assert check.level is Level.WARN and "send_messages" in check.detail


def test_a_clean_quarantine_role_passes():
    guild = build_guild()
    role = FakeRole(id=guild.id + 712, name="Quarantined", position=1, guild=guild)
    guild.roles.append(role)
    assert check_quarantine_role(guild, settings(quarantine_role_id=role.id)).level is Level.OK


# -- mod bot / protection / intents -----------------------------------
def test_mod_bot_states():
    guild = build_guild()
    assert check_mod_bot(guild, settings()).level is Level.WARN, "unset: would blame the bot"
    assert check_mod_bot(guild, settings(mod_bot_id=999)).level is Level.WARN, "not in server"
    human = guild.members[MOD]
    assert check_mod_bot(guild, settings(mod_bot_id=human.id)).level is Level.FAIL, "not a bot"
    bot = FakeMember(id=777, name="ModBot", bot=True, guild=guild)
    guild.members[777] = bot
    assert check_mod_bot(guild, settings(mod_bot_id=777)).level is Level.OK


def test_protection_states():
    assert check_protection(settings(setup_complete=False)).level is Level.FAIL
    assert check_protection(settings(paused=True)).level is Level.WARN
    assert check_protection(settings(enabled=False)).level is Level.FAIL
    assert check_protection(settings()).level is Level.OK


def test_missing_intents_are_called_out_individually():
    bot = types.SimpleNamespace(intents=discord.Intents(guilds=True))
    names = {c.name for c in check_intents(bot)}
    assert names == {"Members intent", "Message Content intent"}
    ok = types.SimpleNamespace(intents=discord.Intents.all())
    assert [c.level for c in check_intents(ok)] == [Level.OK]


def test_tally_counts_each_level():
    checks = check_permissions(build_guild(bot_permissions=perms(manage_roles=True)))
    ok, warn, fail = tally(checks)
    assert (ok, warn, fail) == (1, 4, 1)


# -- simulation --------------------------------------------------------
def test_simulation_for_the_owner_changes_nothing():
    guild = build_guild()
    owner = guild.members[OWNER_A]
    sim = simulate_quarantine(guild, owner, TrustDecision(True, "owner", alert_anyway=True))
    assert "never acts on the owner" in sim.headline and not sim.pulled


def test_simulation_for_shield_itself():
    guild = build_guild()
    sim = simulate_quarantine(guild, guild.me, NOT_TRUSTED)
    assert "never act on myself" in sim.headline


def test_simulation_for_a_trusted_member():
    guild = build_guild()
    sim = simulate_quarantine(guild, guild.members[MOD], TrustDecision(True, "allowlist_user"))
    assert "Trusted" in sim.headline and not sim.pulled


def test_simulation_pulls_every_removable_role_and_mutes():
    guild = build_guild()
    sim = simulate_quarantine(guild, guild.members[ATTACKER], NOT_TRUSTED)
    assert sim.level is Level.OK
    assert set(sim.pulled) == {"Admin", "Blue"}
    assert sim.mute == "muted for 28 days"
    text = render_simulation(guild.members[ATTACKER], sim)
    assert "Nothing was changed" in text and "`Admin`" in text


def test_simulation_flags_a_powerful_role_out_of_reach():
    guild = build_guild()
    founder = FakeRole(
        id=guild.id + 720, name="Founder", position=200,
        permissions=perms(administrator=True), guild=guild,
    )
    guild.roles.append(founder)
    target = guild.members[ATTACKER]
    target.roles.append(founder)
    sim = simulate_quarantine(guild, target, NOT_TRUSTED)
    assert sim.level is Level.WARN, "some roles come off, the powerful one cannot"
    assert [name for name, _ in sim.blocked] == ["Founder"]
    assert "not muted" in sim.mute, "an unremovable admin role also blocks the timeout"


def test_simulation_reports_total_failure_when_nothing_can_be_removed():
    guild = build_guild()
    founder = FakeRole(
        id=guild.id + 721, name="Founder", position=200,
        permissions=perms(administrator=True), guild=guild,
    )
    guild.roles.append(founder)
    victim = FakeMember(id=555, name="Founder", roles=[guild.roles[0], founder], guild=guild)
    sim = simulate_quarantine(guild, victim, NOT_TRUSTED)
    assert sim.level is Level.FAIL and "could NOT contain" in sim.headline


def test_a_harmless_unremovable_role_is_not_a_containment_failure():
    """A Server Booster role is managed, so Shield can't remove it - and doesn't need to.

    It used to count as residual risk, so quarantining any booster reported
    'containment incomplete' and recommended a lockdown.
    """
    guild = build_guild()
    booster = FakeRole(id=guild.id + 722, name="Server Booster", position=2, managed=True, guild=guild)
    guild.roles.append(booster)
    member = FakeMember(id=556, name="Booster", roles=[guild.roles[0], booster, guild.roles[1]], guild=guild)
    sim = simulate_quarantine(guild, member, NOT_TRUSTED)
    assert sim.level is Level.OK
    assert sim.blocked == [], "harmless roles aren't worth reporting"
    assert sim.pulled == ["Blue"]


def test_simulation_without_manage_roles_is_a_failure():
    guild = build_guild(bot_permissions=perms(view_audit_log=True))
    sim = simulate_quarantine(guild, guild.members[ATTACKER], NOT_TRUSTED)
    assert sim.level is Level.FAIL and "Manage Roles" in sim.headline
