"""The ``/shield`` commands: few, clear, and owner-only.

    Protect     setup  status  test  panic  calm  off  on  sensitivity
    People      trust  untrust  release  modbot
    Recovery    incidents  restore
    Learn       help

Protection itself is automatic: anyone (except the owner, trusted users and Shield)
who deletes channels, mass-bans, strips roles or escalates permissions too fast is
quarantined - roles pulled, muted, dropped in the Quarantined role - and the owner is
pinged with buttons to release them. A join flood locks the server instead of banning
joiners. The moderator behind a mod-bot action is read from the mod bot's own logs.

Every reply is an embed in the mod bot's style (see :mod:`shield.ui`). Dangerous
actions (panic, off, restore) ask for a button confirmation first.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import discord
from discord import app_commands
from discord.ext import commands

from shield import ui
from shield.commands.authz import Authority, require, respond
from shield.constants import (
    ActionKey,
    EnforcementStatus,
    RestoreMode,
    RestoreStatus,
    ShieldMode,
    SnapshotKind,
    TrustScope,
)
from shield.db.repositories import UnitOfWork
from shield.diagnostics import (
    Level,
    check_permissions,
    check_protection,
    check_quarantine_role,
    render_simulation,
    run_checks,
    simulate_quarantine,
    tally,
)
from shield.enforcement.release import release_member
from shield.policies.trust import entries_from_rows, evaluate_trust
from shield.restore.applier import RestoreApplier
from shield.restore.planner import (
    build_plan,
    live_settings_from_guild,
    live_state_from_guild,
)
from shield.sensitivity import DESCRIPTIONS, LEVELS, apply_level, detect_level

QUARANTINE_ROLE_NAME = "Quarantined"

LEVEL_CHOICES = [app_commands.Choice(name=level, value=level) for level in LEVELS]

#: What the help screen shows, in order: (heading, [(command, what it does)]).
HELP: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    ("\U0001F680  Get started", (
        ("setup", "turn protection on (one command)"),
        ("modbot", "tell me your mod bot so I blame the moderator"),
        ("trust", "never act on your admins and bots"),
        ("test", "check everything works, safely"),
    )),
    ("\U0001F6E1️  Protection", (
        ("status", "what's on, and what's wrong"),
        ("sensitivity", "strict, normal or relaxed"),
        ("panic", "lock the server down now"),
        ("calm", "lift the lockdown"),
        ("off", "pause protection"),
        ("on", "resume protection"),
    )),
    ("\U0001F465  People", (
        ("release", "free a quarantined member"),
        ("untrust", "stop trusting someone"),
    )),
    ("\U0001F9EF  Recovery", (
        ("incidents", "what happened lately"),
        ("restore", "rebuild deleted channels and roles"),
    )),
)


def command_mention(bot, name: str) -> str:  # noqa: ANN001
    """A clickable ``</shield name:id>`` once the command IDs are known."""
    command_id = getattr(bot, "app_command_ids", {}).get("shield")
    if command_id:
        return f"</shield {name}:{command_id}>"
    return f"`/shield {name}`"


@app_commands.guild_only()
class SimpleShield(commands.GroupCog, name="shield", description="NFPD Shield protection"):
    def __init__(self, bot) -> None:  # noqa: ANN001
        self.bot = bot
        super().__init__()

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    async def _owner(self, interaction: discord.Interaction, command: str, **params) -> bool:  # noqa: ANN003
        return await require(
            interaction, Authority.OWNER, command=f"shield {command}", parameters=params or None
        )

    async def _confirm(
        self,
        interaction: discord.Interaction,
        *,
        title: str,
        description: str,
        confirm_label: str,
        colour: int = ui.DANGER,
    ) -> bool | None:
        """Ask with buttons. ``True`` confirmed, ``False`` cancelled, ``None`` timed out."""
        view = ui.ConfirmView(interaction.user.id, confirm_label=confirm_label)
        embed = ui.base_embed(title, colour, description)
        view.message = await interaction.followup.send(
            embed=embed, view=view, ephemeral=True, wait=True
        )
        await view.wait()
        return view.confirmed

    async def _settings(self, interaction: discord.Interaction):  # noqa: ANN202
        guild = interaction.guild
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(guild.id, guild_name=guild.name, owner_id=guild.owner_id)
            return await uow.guilds.get(guild.id)

    # ------------------------------------------------------------------
    # setup
    # ------------------------------------------------------------------
    @app_commands.command(description="Turn protection on. One command, sensible defaults.")
    @app_commands.describe(
        mod_bot="Your moderation bot, so I blame the moderator and not the bot",
        log_channel="Where alerts go (defaults to this channel)",
    )
    async def setup(
        self,
        interaction: discord.Interaction,
        mod_bot: discord.Member | None = None,
        log_channel: discord.TextChannel | None = None,
    ) -> None:
        if not await self._owner(interaction, "setup"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        channel = log_channel or interaction.channel
        if mod_bot is not None and not mod_bot.bot:
            await respond(interaction, f"{mod_bot.mention} isn't a bot.", ok=False)
            return

        role, role_note = await self._ensure_quarantine_role(guild)
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(guild.id, guild_name=guild.name, owner_id=guild.owner_id)
            await uow.guilds.update(
                guild.id,
                enabled=True,
                mode=ShieldMode.ENFORCE,
                dry_run=False,
                paused=False,
                setup_complete=True,
                log_channel_id=int(getattr(channel, "id", 0)) or None,
                quarantine_role_id=int(role.id) if role else None,
                mod_bot_id=int(mod_bot.id) if mod_bot else None,
                enabled_by=int(interaction.user.id),
                enabled_at=datetime.now(tz=timezone.utc),
            )
        self.bot.pipeline.state_cache.invalidate(guild.id)

        embed = ui.base_embed(
            f"{ui.TICK}  Protection is on",
            ui.SUCCESS,
            "Anyone who nukes this server is quarantined automatically, and you're pinged.",
        )
        embed.add_field(name="Quarantine", value=role_note, inline=False)
        embed.add_field(
            name="Alerts",
            value=channel.mention if channel is not None else "*none set*",
            inline=True,
        )
        embed.add_field(
            name="Mod bot",
            value=mod_bot.mention if mod_bot else f"*not set* - {command_mention(self.bot, 'modbot')}",
            inline=True,
        )
        problems = [c for c in check_permissions(guild) if c.level is not Level.OK]
        if problems:
            embed.add_field(
                name=f"{ui.WARN}  Missing permissions",
                value="\n".join(f"- {c.name}: {c.detail}" for c in problems[:6]),
                inline=False,
            )
        embed.add_field(
            name="Next",
            value=(
                f"1. {command_mention(self.bot, 'trust')} your admins and bots so they aren't caught\n"
                f"2. {command_mention(self.bot, 'test')} to check it all works"
            ),
            inline=False,
        )
        await respond(interaction, embed=embed)

    # ------------------------------------------------------------------
    # test
    # ------------------------------------------------------------------
    @app_commands.command(description="Check everything works, and preview what I'd do to someone.")
    @app_commands.describe(member="Preview what quarantine would do to this member (changes nothing)")
    async def test(
        self, interaction: discord.Interaction, member: discord.Member | None = None
    ) -> None:
        if not await self._owner(interaction, "test", member=getattr(member, "id", None)):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        settings = await self._settings(interaction)
        checks = await run_checks(self.bot, guild, settings)
        ok, warnings, failures = tally(checks)

        if failures:
            colour, head = ui.DANGER, f"{ui.CROSS}  {failures} problem(s) to fix first"
        elif warnings:
            colour, head = ui.WARNING, f"{ui.WARN}  Working, with {warnings} thing(s) to look at"
        else:
            colour, head = ui.SUCCESS, f"{ui.TICK}  Everything checks out"
        embed = ui.base_embed(head, colour)
        groups: dict[str, list[str]] = {}
        for check in checks:
            groups.setdefault(check.group, []).append(check.line())
        for group, lines in groups.items():
            embed.add_field(name=group, value=ui.clamp("\n".join(lines)), inline=False)
        embed.set_footer(
            text=f"{ok} passed  •  {warnings} warning(s)  •  {failures} problem(s)  •  {ui.BRAND}",
            icon_url=ui.brand_icon(),
        )
        embeds = [embed]

        if member is not None:
            async with self.bot.db.begin() as session:
                rows = await UnitOfWork(session).trust.list_for_guild(guild.id)
            trust = evaluate_trust(
                action_key=ActionKey.MASS_BAN,
                actor_id=int(member.id),
                actor_role_ids=[int(r.id) for r in member.roles],
                guild_owner_id=getattr(guild, "owner_id", None),
                bot_user_id=self.bot.selfguard.bot_user_id,
                entries=entries_from_rows(rows),
            )
            sim = simulate_quarantine(guild, member, trust)
            colour = {Level.OK: ui.SUCCESS, Level.WARN: ui.WARNING, Level.FAIL: ui.DANGER}[sim.level]
            preview = ui.base_embed(
                f"\U0001F9EA  Simulation  •  {member}", colour, render_simulation(member, sim)
            )
            preview.set_thumbnail(url=member.display_avatar.url)
            embeds.append(preview)
        else:
            embed.description = (
                f"Pass a member to preview what I'd do to them: {command_mention(self.bot, 'test')} "
                "`member:`"
            )
        await respond(interaction, embeds=embeds)

    # ------------------------------------------------------------------
    # status / help
    # ------------------------------------------------------------------
    @app_commands.command(description="Is protection on, and is anything wrong?")
    async def status(self, interaction: discord.Interaction) -> None:
        if not await self._owner(interaction, "status"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(guild.id, guild_name=guild.name, owner_id=guild.owner_id)
            settings = await uow.guilds.get(guild.id)
            policies = await uow.policies.list_for_guild(guild.id)
            trusted = await uow.trust.list_for_guild(guild.id)
            recent = await uow.incidents.list_recent(guild.id, limit=1)
            counts = await uow.incidents.counts_by_status(
                guild.id, datetime.now(tz=timezone.utc) - timedelta(days=7)
            )
            snapshot = await uow.snapshots.latest(guild.id, validated_only=True)

        protection = check_protection(settings)
        if protection.level is Level.OK:
            colour, state = ui.SUCCESS, "\U0001F7E2  On"
        elif protection.level is Level.WARN:
            colour, state = ui.WARNING, "\U0001F7E1  Paused"
        else:
            colour, state = ui.DANGER, "\U0001F534  Off"
        level = detect_level(
            (p.action_key, p.threshold_count, p.window_seconds) for p in policies
        )
        problems = [
            c
            for c in (*check_permissions(guild), check_quarantine_role(guild, settings))
            if c.level is Level.FAIL
        ]

        embed = ui.base_embed(f"\U0001F6E1️  {guild.name}", colour)
        embed.add_field(name="Protection", value=state, inline=True)
        embed.add_field(name="Sensitivity", value=level.capitalize(), inline=True)
        embed.add_field(
            name="Alerts",
            value=f"<#{settings.log_channel_id}>" if settings.log_channel_id else "*not set*",
            inline=True,
        )
        embed.add_field(
            name="Mod bot",
            value=f"<@{settings.mod_bot_id}>" if settings.mod_bot_id else "*not set*",
            inline=True,
        )
        embed.add_field(
            name="Quarantine role",
            value=f"<@&{settings.quarantine_role_id}>" if settings.quarantine_role_id else "*none*",
            inline=True,
        )
        protective = []
        if settings.lockdown_active:
            protective.append("\U0001F512 lockdown")
        if settings.raid_mode_active:
            protective.append("\U0001F30A raid mode")
        embed.add_field(name="Lockdown", value=", ".join(protective) or "off", inline=True)

        names = [f"<@{t.entity_id}>" if t.entity_type == "user" else f"<@&{t.entity_id}>" for t in trusted]
        shown = ", ".join(names[:8]) + (f" +{len(names) - 8} more" if len(names) > 8 else "")
        embed.add_field(
            name=f"Trusted ({len(names)})",
            value=shown or "*nobody. The owner is always safe.*",
            inline=False,
        )
        total = sum(counts.values())
        last = f", last <t:{int(recent[0].detected_at.timestamp())}:R>" if recent else ""
        embed.add_field(
            name="This week",
            value=(f"{total} incident(s){last}" if total else "quiet, no incidents"),
            inline=True,
        )
        embed.add_field(
            name="Backup",
            value=f"<t:{int(snapshot.taken_at.timestamp())}:R>" if snapshot else "*none yet*",
            inline=True,
        )
        if problems:
            embed.add_field(
                name=f"{ui.CROSS}  Needs attention",
                value=f"{len(problems)} problem(s). Run {command_mention(self.bot, 'test')} for details.",
                inline=False,
            )
        await respond(interaction, embed=embed)

    @app_commands.command(description="What every command does.")
    async def help(self, interaction: discord.Interaction) -> None:
        if not await self._owner(interaction, "help"):
            return
        embed = ui.base_embed(
            f"\U0001F6E1️  {ui.BRAND}",
            ui.NEUTRAL,
            "Automatic anti-nuke and anti-raid. Anyone who deletes channels, mass-bans, "
            "strips roles or escalates permissions too fast is **quarantined** and you "
            "are pinged. Only the server owner can use these.",
        )
        for heading, items in HELP:
            embed.add_field(
                name=heading,
                value="\n".join(f"{command_mention(self.bot, name)}  {blurb}" for name, blurb in items),
                inline=False,
            )
        await respond(interaction, embed=embed)

    # ------------------------------------------------------------------
    # protection controls
    # ------------------------------------------------------------------
    @app_commands.command(description="Lock the server down right now.")
    async def panic(self, interaction: discord.Interaction) -> None:
        if not await self._owner(interaction, "panic"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        confirmed = await self._confirm(
            interaction,
            title=f"\U0001F512  Lock down {guild.name}?",
            description=(
                "This raises verification to the highest level, pauses invites and adds "
                f"slowmode. {command_mention(self.bot, 'calm')} undoes it exactly."
            ),
            confirm_label="Lock it down",
        )
        if not confirmed:
            await respond(
                interaction,
                "Nothing changed." if confirmed is False else "Timed out. Nothing changed.",
            )
            return
        result = await self.bot.lockdown.enable_lockdown(guild, reason=f"panic by {interaction.user}")
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(guild.id)
            await uow.guilds.enter_protective_mode(
                guild.id, "lockdown", result.previous_state, lockdown_reason="panic"
            )
        self.bot.pipeline.state_cache.invalidate(guild.id)
        await respond(
            interaction,
            f"**Server locked down.** {result.summary()}\n"
            f"{command_mention(self.bot, 'calm')} lifts it.",
            ok=not result.failed,
        )

    @app_commands.command(description="Lift the lockdown.")
    async def calm(self, interaction: discord.Interaction) -> None:
        if not await self._owner(interaction, "calm"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        async with self.bot.db.begin() as session:
            settings = await UnitOfWork(session).guilds.ensure(guild.id)
            previous = dict(settings.lockdown_state or {})
            active = settings.lockdown_active
        if not active:
            await respond(interaction, "The server isn't locked down.")
            return
        result = await self.bot.lockdown.disable_lockdown(guild, previous)
        async with self.bot.db.begin() as session:
            await UnitOfWork(session).guilds.update(
                guild.id,
                lockdown_active=False,
                lockdown_reason=None,
                lockdown_state=None,
                protective_mode=None,
            )
        self.bot.pipeline.state_cache.invalidate(guild.id)
        await respond(interaction, f"**Lockdown lifted.** {result.summary()}", ok=not result.failed)

    @app_commands.command(description="Pause all protection.")
    async def off(self, interaction: discord.Interaction) -> None:
        if not await self._owner(interaction, "off"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        confirmed = await self._confirm(
            interaction,
            title=f"{ui.WARN}  Pause protection?",
            description=(
                "While paused I watch but never act: nobody gets quarantined and nothing "
                f"is locked. {command_mention(self.bot, 'on')} resumes."
            ),
            confirm_label="Pause",
            colour=ui.WARNING,
        )
        if not confirmed:
            await respond(
                interaction,
                "Still protected." if confirmed is False else "Timed out. Still protected.",
            )
            return
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(interaction.guild_id)
            await uow.guilds.update(interaction.guild_id, paused=True, pause_reason="/shield off")
        self.bot.pipeline.state_cache.invalidate(interaction.guild_id)
        await respond(
            interaction,
            f"**Paused.** {command_mention(self.bot, 'on')} to resume.",
            ok=False,
        )

    @app_commands.command(description="Resume protection.")
    async def on(self, interaction: discord.Interaction) -> None:
        if not await self._owner(interaction, "on"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            settings = await uow.guilds.ensure(interaction.guild_id)
            if not settings.setup_complete:
                await respond(
                    interaction, f"Run {command_mention(self.bot, 'setup')} first.", ok=False
                )
                return
            await uow.guilds.update(
                interaction.guild_id, paused=False, pause_reason=None, enabled=True
            )
        self.bot.pipeline.state_cache.invalidate(interaction.guild_id)
        await respond(interaction, "**Protection resumed.**")

    @app_commands.command(description="How easily I trigger: strict, normal or relaxed.")
    @app_commands.describe(level="Leave empty to see the current level")
    @app_commands.choices(level=LEVEL_CHOICES)
    async def sensitivity(
        self, interaction: discord.Interaction, level: app_commands.Choice[str] | None = None
    ) -> None:
        if not await self._owner(
            interaction, "sensitivity", level=level.value if level else None
        ):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(guild.id, guild_name=guild.name, owner_id=guild.owner_id)
            if level is not None:
                await apply_level(uow, guild.id, level.value, int(interaction.user.id))
            policies = await uow.policies.list_for_guild(guild.id)
        if level is not None:
            self.bot.pipeline.state_cache.invalidate(guild.id)
        current = detect_level((p.action_key, p.threshold_count, p.window_seconds) for p in policies)

        embed = ui.base_embed(
            f"Sensitivity: {current.capitalize()}",
            ui.SUCCESS if level is not None else ui.NEUTRAL,
            "Set." if level is not None else None,
        )
        for name in LEVELS:
            marker = "▶ " if name == current else ""
            embed.add_field(name=f"{marker}{name.capitalize()}", value=DESCRIPTIONS[name], inline=False)
        await respond(interaction, embed=embed)

    # ------------------------------------------------------------------
    # people
    # ------------------------------------------------------------------
    @app_commands.command(description="Never act on a user or role (your admins, your bots).")
    @app_commands.describe(user="User to trust", role="Role to trust (everyone holding it)")
    async def trust(
        self,
        interaction: discord.Interaction,
        user: discord.Member | None = None,
        role: discord.Role | None = None,
    ) -> None:
        if not await self._owner(
            interaction, "trust", user=getattr(user, "id", None), role=getattr(role, "id", None)
        ):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        if (user is None) == (role is None):
            await respond(interaction, "Pick exactly one: a user **or** a role.", ok=False)
            return
        if role is not None and role.is_default():
            await respond(
                interaction, "Trusting `@everyone` would switch protection off for everyone.", ok=False
            )
            return
        kind = "user" if user else "role"
        entity_id = int(user.id) if user else int(role.id)
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(interaction.guild_id)
            await uow.trust.add(
                interaction.guild_id,
                entity_type=kind,
                entity_id=entity_id,
                scopes=[TrustScope.ALL],
                added_by=int(interaction.user.id),
            )
        self.bot.pipeline.state_cache.invalidate(interaction.guild_id)
        who = user.mention if user else role.mention
        await respond(
            interaction,
            f"**Trusted** {who}. I will never act on them. "
            f"{command_mention(self.bot, 'untrust')} undoes it.",
        )

    @app_commands.command(description="Stop trusting a user or role.")
    @app_commands.describe(user="Trusted user", role="Trusted role")
    async def untrust(
        self,
        interaction: discord.Interaction,
        user: discord.User | None = None,
        role: discord.Role | None = None,
    ) -> None:
        if not await self._owner(
            interaction, "untrust", user=getattr(user, "id", None), role=getattr(role, "id", None)
        ):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        if (user is None) == (role is None):
            await respond(interaction, "Pick exactly one: a user **or** a role.", ok=False)
            return
        kind = "user" if user else "role"
        entity_id = int(user.id) if user else int(role.id)
        async with self.bot.db.begin() as session:
            removed = await UnitOfWork(session).trust.remove(interaction.guild_id, kind, entity_id)
        self.bot.pipeline.state_cache.invalidate(interaction.guild_id)
        await respond(
            interaction,
            "**No longer trusted.**" if removed else "They weren't trusted.",
            ok=bool(removed),
        )

    @app_commands.command(description="Free a quarantined member and give their roles back.")
    @app_commands.describe(user="The quarantined member", trust="Also trust them so it can't recur")
    async def release(
        self, interaction: discord.Interaction, user: discord.Member, trust: bool = False
    ) -> None:
        if not await self._owner(interaction, "release", user=user.id, trust=trust):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        result = await release_member(
            self.bot,
            interaction.guild,
            int(user.id),
            moderator_id=int(interaction.user.id),
            trust=trust,
        )
        await respond(interaction, f"**Released** {user.mention}: {result.summary()}", ok=result.ok)

    @app_commands.command(description="Name your mod bot so I blame the moderator, not the bot.")
    @app_commands.describe(bot="Your moderation bot; leave empty to stop reading one")
    async def modbot(
        self, interaction: discord.Interaction, bot: discord.Member | None = None
    ) -> None:
        if not await self._owner(interaction, "modbot", bot=getattr(bot, "id", None)):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        if bot is not None and not bot.bot:
            await respond(interaction, f"{bot.mention} isn't a bot.", ok=False)
            return
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(interaction.guild_id)
            await uow.guilds.update(interaction.guild_id, mod_bot_id=int(bot.id) if bot else None)
        self.bot.pipeline.state_cache.invalidate(interaction.guild_id)
        await respond(
            interaction,
            f"Now reading moderators from {bot.mention}'s logs. A mass-ban through it is "
            "held against the moderator, not the bot."
            if bot
            else "Stopped reading a mod bot.",
        )

    # ------------------------------------------------------------------
    # recovery
    # ------------------------------------------------------------------
    @app_commands.command(description="What has happened lately.")
    async def incidents(self, interaction: discord.Interaction) -> None:
        if not await self._owner(interaction, "incidents"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        async with self.bot.db.begin() as session:
            rows = list(await UnitOfWork(session).incidents.list_recent(interaction.guild_id, limit=50))
        if not rows:
            await respond(
                interaction,
                "No incidents yet. "
                f"{command_mention(self.bot, 'test')} shows what an alert looks like.",
            )
            return

        per_page = 5
        chunks = [rows[i : i + per_page] for i in range(0, len(rows), per_page)]
        pages = []
        for number, chunk in enumerate(chunks, start=1):
            embed = discord.Embed(color=ui.NEUTRAL, timestamp=discord.utils.utcnow())
            embed.set_author(name="Incident history", icon_url=ui.brand_icon())
            for row in chunk:
                style = ui.style_for(row.action_key)
                who = f"<@{row.actor_id}>" if row.actor_id else "unidentified"
                embed.add_field(
                    name=f"{style.icon}  #{row.id}  •  {style.title}",
                    value=(
                        f"{who}  •  {_outcome_label(row)}  •  "
                        f"<t:{int(row.detected_at.timestamp())}:R>"
                    ),
                    inline=False,
                )
            embed.set_footer(
                text=f"Page {number} of {len(chunks)}  •  {len(rows)} shown  •  {ui.BRAND}",
                icon_url=ui.brand_icon(),
            )
            pages.append(embed)

        view = ui.PagedView(interaction.user.id, pages)
        view.message = await interaction.followup.send(
            embed=view.current(), view=view if len(pages) > 1 else discord.utils.MISSING,
            ephemeral=True, wait=True,
        )

    @app_commands.command(description="Rebuild deleted channels and roles from the latest backup.")
    async def restore(self, interaction: discord.Interaction) -> None:
        if not await self._owner(interaction, "restore"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        try:
            loaded = await self.bot.snapshots.latest_valid(guild.id)
        except Exception as exc:  # noqa: BLE001 - e.g. the encryption key changed
            await respond(interaction, f"I can't read the backup: {exc}", ok=False)
            return
        if loaded is None:
            await respond(
                interaction,
                "There's no backup yet. I take one at start-up and every few hours.",
                ok=False,
            )
            return
        meta, payload = loaded
        roles, channels = live_state_from_guild(guild)
        plan = build_plan(
            guild_id=guild.id,
            snapshot_version=meta["version"],
            payload=payload,
            live_roles=roles,
            live_channels=channels,
            live_settings=live_settings_from_guild(guild),
        )
        if plan.write_count == 0:
            await respond(
                interaction, "Nothing to restore: everything in the latest backup still exists."
            )
            return

        confirmed = await self._confirm(
            interaction,
            title=f"\U0001F9EF  Restore from backup v{meta['version']}?",
            description=(
                f"Taken <t:{int(meta['taken_at'].timestamp())}:R>.\n\n"
                + plan.render(limit=12)
                + "\n\nRecreated channels and roles get **new IDs**. Messages, invites and "
                "webhooks can't be restored. A safety backup is taken first, and nothing "
                "that exists now is touched."
            ),
            confirm_label="Restore",
            colour=ui.WARNING,
        )
        if not confirmed:
            await respond(
                interaction,
                "Nothing restored." if confirmed is False else "Timed out. Nothing restored.",
            )
            return
        if not self.bot.limiter.allow("restore", guild.id):
            await respond(
                interaction,
                "Restore is rate limited for this server. Wait a few minutes.",
                ok=False,
            )
            return

        await self.bot.snapshots.capture(
            guild, kind=SnapshotKind.PRE_RESTORE, taken_by=int(interaction.user.id),
            bypass_rate_limit=True,
        )
        roles, channels = live_state_from_guild(guild)  # re-plan against current state
        plan = build_plan(
            guild_id=guild.id,
            snapshot_version=meta["version"],
            payload=payload,
            live_roles=roles,
            live_channels=channels,
            live_settings=live_settings_from_guild(guild),
        )
        async with self.bot.db.begin() as session:
            job = await UnitOfWork(session).restores.create(
                guild_id=guild.id,
                snapshot_id=int(meta["id"]),
                mode=RestoreMode.APPLY,
                status=RestoreStatus.APPLYING,
                requested_by=int(interaction.user.id),
                plan=plan.as_dict(),
            )
            job_id = job.id
        outcome = await RestoreApplier(selfguard=self.bot.selfguard).apply(
            guild,
            plan,
            reason=f"NFPD Shield restore of backup v{meta['version']} by {interaction.user}",
        )
        status = {
            "completed": RestoreStatus.COMPLETED,
            "partial": RestoreStatus.PARTIAL,
            "failed": RestoreStatus.FAILED,
        }[outcome.status_label]
        async with self.bot.db.begin() as session:
            await UnitOfWork(session).restores.finish(
                job_id,
                guild_id=guild.id,
                status=status,
                result=outcome.as_dict(),
                id_map=outcome.id_map,
                approved_by=int(interaction.user.id),
            )
        await respond(
            interaction,
            f"**Restore {outcome.status_label}.**\n{outcome.render()}\n\n"
            "Anything that pointed at the old channels or roles needs re-pointing.",
            ok=outcome.status_label == "completed",
        )

    # ------------------------------------------------------------------
    # internals
    # ------------------------------------------------------------------
    async def _ensure_quarantine_role(self, guild) -> tuple[object | None, str]:  # noqa: ANN001
        existing = discord.utils.get(guild.roles, name=QUARANTINE_ROLE_NAME)
        if existing is not None:
            return existing, f"Using the existing **{QUARANTINE_ROLE_NAME}** role."
        perms = getattr(getattr(guild, "me", None), "guild_permissions", None)
        if not (getattr(perms, "manage_roles", False) or getattr(perms, "administrator", False)):
            return None, f"{ui.CROSS} Couldn't create a **{QUARANTINE_ROLE_NAME}** role: I lack Manage Roles."
        try:
            role = await guild.create_role(
                name=QUARANTINE_ROLE_NAME,
                permissions=discord.Permissions.none(),
                reason="NFPD Shield quarantine role",
            )
            return role, f"Created the {role.mention} role."
        except discord.HTTPException:
            return None, f"{ui.CROSS} Couldn't create the **{QUARANTINE_ROLE_NAME}** role."


def _outcome_label(row) -> str:  # noqa: ANN001
    """One short phrase for an incident row."""
    if row.dry_run or row.outcome is EnforcementStatus.DRY_RUN:
        return "would act"
    if row.outcome in (EnforcementStatus.SUCCEEDED, EnforcementStatus.PARTIAL):
        return {
            "quarantine": "quarantined",
            "timeout": "timed out",
            "raid_mode": "raid mode",
            "lockdown": "locked down",
        }.get(row.response.value, "alerted")
    if row.outcome is EnforcementStatus.FAILED:
        return "failed to stop"
    return "alerted"


async def setup(bot) -> None:  # noqa: ANN001
    await bot.add_cog(SimpleShield(bot))
