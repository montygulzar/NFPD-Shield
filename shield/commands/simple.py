"""The simple command surface - a small, Wick-style set of slash commands.

Everything that made the old surface hard to use (modes, dry-run, policy
versions, per-detector thresholds, six trust scopes, operator tiers) is gone.
What is left:

    /shield setup      turn protection on, with sensible defaults
    /shield modbot     name the moderation bot whose logs Shield reads
    /shield trust      stop policing a user or role (your admins, your bots)
    /shield untrust    undo that
    /shield trusted    list who is trusted
    /shield release    free a quarantined member and give their roles back
    /shield panic      lock the server down now
    /shield calm       lift the lockdown
    /shield status     is it on, and what happened lately
    /shield off | on   pause / resume everything

Protection is automatic: anyone (except the owner, trusted users, and Shield
itself) who deletes channels, mass-bans, strips roles or escalates permissions
too fast is quarantined - every role pulled, dropped in the quarantine role -
and you are pinged. A join flood locks the server instead of banning joiners.
The moderator behind a mod-bot action is read from the mod bot's own logs.
"""

from __future__ import annotations

from datetime import datetime, timezone

import discord
from discord import app_commands
from discord.ext import commands

from shield.commands.authz import Authority, require, respond
from shield.constants import ShieldMode, TrustScope
from shield.db.repositories import UnitOfWork

QUARANTINE_ROLE_NAME = "Quarantined"


@app_commands.guild_only()
class SimpleShield(commands.GroupCog, name="shield", description="NFPD Shield protection"):
    def __init__(self, bot) -> None:  # noqa: ANN001
        self.bot = bot
        super().__init__()

    # -- setup ---------------------------------------------------------
    @app_commands.command(description="Turn protection on with sensible defaults")
    @app_commands.describe(
        mod_bot="Your moderation bot - Shield reads the real moderator from its logs",
        log_channel="Where to post alerts (defaults to this channel)",
    )
    async def setup(
        self,
        interaction: discord.Interaction,
        mod_bot: discord.Member | None = None,
        log_channel: discord.TextChannel | None = None,
    ) -> None:
        if not await require(interaction, Authority.OWNER, command="shield setup"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        channel = log_channel or interaction.channel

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

        lines = ["**Protection is ON.**", role_note]
        if channel is not None:
            lines.append(f"Alerts go to {channel.mention}.")
        lines.append(
            f"Reading moderators from {mod_bot.mention}." if mod_bot
            else "No mod bot set - use `/shield modbot` so Shield blames the moderator, not the bot."
        )
        missing = self._missing_permissions(guild)
        if missing:
            lines.append("\n**I'm missing permissions:** " + ", ".join(f"`{p}`" for p in missing))
        lines.append(
            "\nTrust your admins and bots with `/shield trust` so they aren't caught."
        )
        await respond(interaction, "\n".join(x for x in lines if x))

    # -- mod bot -------------------------------------------------------
    @app_commands.command(description="Name the mod bot whose logs Shield reads (or clear it)")
    @app_commands.describe(bot="The moderation bot; leave empty to stop reading a mod bot")
    async def modbot(
        self, interaction: discord.Interaction, bot: discord.Member | None = None
    ) -> None:
        if not await require(interaction, Authority.OWNER, command="shield modbot"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        if bot is not None and not bot.bot:
            await respond(interaction, f"{bot.mention} is not a bot.")
            return
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(interaction.guild_id)
            await uow.guilds.update(interaction.guild_id, mod_bot_id=int(bot.id) if bot else None)
        self.bot.pipeline.state_cache.invalidate(interaction.guild_id)
        await respond(
            interaction,
            f"Now reading moderators from {bot.mention}'s logs." if bot
            else "Stopped reading a mod bot.",
        )

    # -- trust ---------------------------------------------------------
    @app_commands.command(description="Stop policing a user or role (your admins, your bots)")
    @app_commands.describe(user="User to trust", role="Role to trust (everyone with it)")
    async def trust(
        self,
        interaction: discord.Interaction,
        user: discord.Member | None = None,
        role: discord.Role | None = None,
    ) -> None:
        if not await require(interaction, Authority.OWNER, command="shield trust"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        if (user is None) == (role is None):
            await respond(interaction, "Pick exactly one: a user **or** a role.")
            return
        if role is not None and role.is_default():
            await respond(interaction, "Trusting `@everyone` would switch protection off for everyone.")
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
        await respond(interaction, f"**Trusted** {who}. Shield will no longer act on them.")

    @app_commands.command(description="Undo /shield trust")
    @app_commands.describe(user="Trusted user", role="Trusted role")
    async def untrust(
        self,
        interaction: discord.Interaction,
        user: discord.User | None = None,
        role: discord.Role | None = None,
    ) -> None:
        if not await require(interaction, Authority.OWNER, command="shield untrust"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        if (user is None) == (role is None):
            await respond(interaction, "Pick exactly one: a user **or** a role.")
            return
        kind = "user" if user else "role"
        entity_id = int(user.id) if user else int(role.id)
        async with self.bot.db.begin() as session:
            removed = await UnitOfWork(session).trust.remove(interaction.guild_id, kind, entity_id)
        self.bot.pipeline.state_cache.invalidate(interaction.guild_id)
        await respond(interaction, "**Untrusted.**" if removed else "They weren't trusted.")

    @app_commands.command(description="List trusted users and roles")
    async def trusted(self, interaction: discord.Interaction) -> None:
        if not await require(interaction, Authority.OWNER, command="shield trusted"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(interaction.guild_id)
            entries = await uow.trust.list_for_guild(interaction.guild_id)
        if not entries:
            await respond(
                interaction,
                "Nobody is trusted yet. The server owner is always safe; trust your "
                "admins and bots with `/shield trust`.",
            )
            return
        lines = ["**Trusted** (never acted on):"]
        for e in entries:
            mention = f"<@{e.entity_id}>" if e.entity_type == "user" else f"<@&{e.entity_id}>"
            lines.append(f"- {mention}")
        await respond(interaction, "\n".join(lines))

    # -- release -------------------------------------------------------
    @app_commands.command(description="Free a quarantined member and give their roles back")
    @app_commands.describe(user="The quarantined member")
    async def release(self, interaction: discord.Interaction, user: discord.Member) -> None:
        if not await require(interaction, Authority.OWNER, command="shield release"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(guild.id)
            settings = await uow.guilds.get(guild.id)
            record = await uow.enforcement.latest_quarantine_for_target(guild.id, int(user.id))
        quarantine_role_id = getattr(settings, "quarantine_role_id", None)

        restored, failed = [], []
        role_ids = list((record.before_state or {}).get("removed_role_ids", [])) if record else []
        to_add = [guild.get_role(int(r)) for r in role_ids]
        to_add = [r for r in to_add if r is not None]
        self.bot.selfguard.register(guild.id, "member_role_update", int(user.id))
        try:
            if to_add:
                await user.add_roles(*to_add, reason=f"Shield release by {interaction.user}")
                restored = [r.name for r in to_add]
            if quarantine_role_id:
                qrole = guild.get_role(int(quarantine_role_id))
                if qrole is not None and qrole in user.roles:
                    await user.remove_roles(qrole, reason=f"Shield release by {interaction.user}")
        except discord.HTTPException as exc:
            failed.append(f"{type(exc).__name__}")

        msg = f"**Released** {user.mention}."
        if restored:
            msg += f" Restored {len(restored)} role(s): " + ", ".join(restored)
        elif record is None:
            msg += " (No quarantine on record - removed the quarantine role if present.)"
        if failed:
            msg += "\n**Some changes failed:** " + ", ".join(failed)
        await respond(interaction, msg)

    # -- panic / calm --------------------------------------------------
    @app_commands.command(description="Lock the server down right now")
    async def panic(self, interaction: discord.Interaction) -> None:
        if not await require(interaction, Authority.OWNER, command="shield panic"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        result = await self.bot.lockdown.enable_lockdown(
            guild, reason=f"panic by {interaction.user}"
        )
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(guild.id)
            await uow.guilds.enter_protective_mode(
                guild.id, "lockdown", result.previous_state, lockdown_reason="panic"
            )
        self.bot.pipeline.state_cache.invalidate(guild.id)
        body = f"**Server locked down.** {result.summary()}"
        if result.failed:
            body += "\nSome steps failed - check my role position and permissions."
        await respond(interaction, body)

    @app_commands.command(description="Lift the lockdown")
    async def calm(self, interaction: discord.Interaction) -> None:
        if not await require(interaction, Authority.OWNER, command="shield calm"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            settings = await uow.guilds.ensure(guild.id)
            previous = dict(settings.lockdown_state or {})
            active = settings.lockdown_active
        if not active:
            await respond(interaction, "The server isn't locked down.")
            return
        result = await self.bot.lockdown.disable_lockdown(guild, previous)
        async with self.bot.db.begin() as session:
            await UnitOfWork(session).guilds.update(
                guild.id, lockdown_active=False, lockdown_reason=None,
                lockdown_state=None, protective_mode=None,
            )
        self.bot.pipeline.state_cache.invalidate(guild.id)
        await respond(interaction, f"**Lockdown lifted.** {result.summary()}")

    # -- on / off ------------------------------------------------------
    @app_commands.command(description="Pause all protection")
    async def off(self, interaction: discord.Interaction) -> None:
        if not await require(interaction, Authority.OWNER, command="shield off"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            await uow.guilds.ensure(interaction.guild_id)
            await uow.guilds.update(interaction.guild_id, paused=True, pause_reason="/shield off")
        self.bot.pipeline.state_cache.invalidate(interaction.guild_id)
        await respond(
            interaction,
            "**Paused.** Shield watches but takes no action. `/shield on` to resume.",
        )

    @app_commands.command(description="Resume protection")
    async def on(self, interaction: discord.Interaction) -> None:
        if not await require(interaction, Authority.OWNER, command="shield on"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            settings = await uow.guilds.ensure(interaction.guild_id)
            if not settings.setup_complete:
                await respond(interaction, "Run `/shield setup` first.")
                return
            await uow.guilds.update(
                interaction.guild_id, paused=False, pause_reason=None, enabled=True
            )
        self.bot.pipeline.state_cache.invalidate(interaction.guild_id)
        await respond(interaction, "**Protection resumed.**")

    # -- status --------------------------------------------------------
    @app_commands.command(description="Is protection on, and what happened lately")
    async def status(self, interaction: discord.Interaction) -> None:
        if not await require(interaction, Authority.OWNER, command="shield status"):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        guild = interaction.guild
        async with self.bot.db.begin() as session:
            uow = UnitOfWork(session)
            settings = await uow.guilds.ensure(
                guild.id, guild_name=guild.name, owner_id=guild.owner_id
            )
            recent = await uow.incidents.list_recent(guild.id, limit=5)
            trust_count = len(await uow.trust.list_for_guild(guild.id))

        if settings.paused:
            state = "PAUSED"
        elif settings.enabled and settings.setup_complete:
            state = "ON"
        else:
            state = "OFF - run /shield setup"
        lines = [
            f"**NFPD Shield: {state}**",
            f"Lockdown: {'ACTIVE' if settings.lockdown_active else 'off'}"
            + (" | raid mode ACTIVE" if settings.raid_mode_active else ""),
            f"Mod bot: {f'<@{settings.mod_bot_id}>' if settings.mod_bot_id else 'not set'}",
            "Quarantine role: "
            + (f"<@&{settings.quarantine_role_id}>" if settings.quarantine_role_id else "**none**"),
            "Log channel: "
            + (f"<#{settings.log_channel_id}>" if settings.log_channel_id else "**not set**"),
            f"Trusted: {trust_count}",
        ]
        missing = self._missing_permissions(guild)
        if missing:
            lines.append("**Missing permissions:** " + ", ".join(f"`{p}`" for p in missing))
        if recent:
            lines.append("\n**Recent:**")
            for r in recent:
                who = f"<@{r.actor_id}>" if r.actor_id else "unknown"
                lines.append(
                    f"- <t:{int(r.detected_at.timestamp())}:R> {r.action_key.value} by {who}"
                    f" → {r.outcome.value}"
                )
        await respond(interaction, "\n".join(lines))

    # -- helpers -------------------------------------------------------
    async def _ensure_quarantine_role(self, guild) -> tuple[object | None, str]:  # noqa: ANN001
        existing = discord.utils.get(guild.roles, name=QUARANTINE_ROLE_NAME)
        if existing is not None:
            return existing, f"Using the existing **{QUARANTINE_ROLE_NAME}** role."
        perms = getattr(getattr(guild, "me", None), "guild_permissions", None)
        if not (getattr(perms, "manage_roles", False) or getattr(perms, "administrator", False)):
            return None, "**Could not create a quarantine role** (I lack Manage Roles)."
        try:
            role = await guild.create_role(
                name=QUARANTINE_ROLE_NAME,
                permissions=discord.Permissions.none(),
                reason="NFPD Shield quarantine role",
            )
            return role, f"Created the **{QUARANTINE_ROLE_NAME}** role."
        except discord.HTTPException:
            return None, "**Could not create a quarantine role.**"

    @staticmethod
    def _missing_permissions(guild) -> list[str]:  # noqa: ANN001
        perms = getattr(getattr(guild, "me", None), "guild_permissions", None)
        if perms is None or getattr(perms, "administrator", False):
            return []
        needed = {
            "view_audit_log": "see who did it",
            "manage_roles": "quarantine attackers",
            "manage_guild": "lock the server down",
            "moderate_members": "time out spammers",
            "send_messages": "post alerts",
        }
        return [p for p in needed if not getattr(perms, p, False)]


async def setup(bot) -> None:  # noqa: ANN001
    await bot.add_cog(SimpleShield(bot))
