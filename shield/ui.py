"""Look and feel: palette, per-action styles, embed builders and reusable views.

Modelled on the NFPD Mod Bot's ``embeds.py`` / ``views.py`` so both bots read as
one product: the same palette, an icon + title "author line" per kind of event,
the target's avatar as a thumbnail, and a branded footer carrying the bot's own
avatar.

This module is a leaf: it imports nothing from the rest of Shield except the
action enum, so it is safe to use from the notifier, the commands and the tests.
"""

from __future__ import annotations

from typing import NamedTuple

import discord

from shield.constants import ActionKey

BRAND = "NFPD Shield"

NEUTRAL = 0x5865F2
SUCCESS = 0x3BA55D
WARNING = 0xF5A524
DANGER = 0xD93A3A
MUTED = 0x4F545C

TICK = "✅"
WARN = "⚠️"
CROSS = "❌"

EMBED_FIELD_LIMIT = 1024
EMBED_DESCRIPTION_LIMIT = 4096

# Set once at startup via set_brand_icon() so every embed carries the bot's avatar.
# Always read it through brand_icon(): binding it by value at import time would
# freeze it at None, because the avatar is only known after login.
_brand_icon_url: str | None = None


def set_brand_icon(url: str | None) -> None:
    global _brand_icon_url
    _brand_icon_url = url


def brand_icon() -> str | None:
    return _brand_icon_url


class ActionStyle(NamedTuple):
    icon: str
    title: str


#: One icon + title per detector, shown on the author line of an alert.
ACTION_STYLES: dict[ActionKey, ActionStyle] = {
    ActionKey.MASS_BAN: ActionStyle("\U0001F6D1", "Mass ban"),
    ActionKey.MASS_KICK: ActionStyle("\U0001F6AA", "Mass kick"),
    ActionKey.CHANNEL_DELETE: ActionStyle("\U0001F5D1️", "Channel deleted"),
    ActionKey.CHANNEL_CREATE_FLOOD: ActionStyle("\U0001F4DA", "Channel spam"),
    ActionKey.ROLE_DELETE: ActionStyle("\U0001F5D1️", "Role deleted"),
    ActionKey.ROLE_CREATE_FLOOD: ActionStyle("\U0001F4DA", "Role spam"),
    ActionKey.DANGEROUS_PERMISSION_CHANGE: ActionStyle("\U0001F511", "Permission escalation"),
    ActionKey.DANGEROUS_ROLE_GRANT: ActionStyle("\U0001F451", "Dangerous role granted"),
    ActionKey.BOT_ADD: ActionStyle("\U0001F916", "Bot added"),
    ActionKey.WEBHOOK_CREATE: ActionStyle("\U0001FA9D", "Webhook created"),
    ActionKey.WEBHOOK_DELETE: ActionStyle("\U0001FA9D", "Webhook deleted"),
    ActionKey.WEBHOOK_UPDATE: ActionStyle("\U0001FA9D", "Webhook changed"),
    ActionKey.MASS_MENTION: ActionStyle("\U0001F4E2", "Mass mention"),
    ActionKey.JOIN_FLOOD: ActionStyle("\U0001F30A", "Join flood"),
    ActionKey.MESSAGE_SPAM: ActionStyle("\U0001F4AC", "Message spam"),
    ActionKey.DUPLICATE_SPAM: ActionStyle("\U0001F501", "Repeated messages"),
    ActionKey.GUILD_SETTINGS_CHANGE: ActionStyle("⚙️", "Server settings changed"),
    ActionKey.VANITY_URL_CHANGE: ActionStyle("\U0001F517", "Vanity URL changed"),
}

FALLBACK_STYLE = ActionStyle("\U0001F4CB", "Activity")


def style_for(action: ActionKey | str) -> ActionStyle:
    try:
        key = action if isinstance(action, ActionKey) else ActionKey(str(action))
    except ValueError:
        return FALLBACK_STYLE
    return ACTION_STYLES.get(key, FALLBACK_STYLE)


def clamp(
    text: str | None, limit: int = EMBED_FIELD_LIMIT, *, empty: str = "*Not specified*"
) -> str:
    """Discord rejects embed fields that are empty or over the character limit."""
    if not text or not text.strip():
        return empty
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3].rstrip() + "..."


def base_embed(title: str | None, color: int, description: str | None = None) -> discord.Embed:
    embed = discord.Embed(
        title=title, description=description, color=color, timestamp=discord.utils.utcnow()
    )
    embed.set_footer(text=BRAND, icon_url=brand_icon())
    return embed


def notice(message: str, *, ok: bool = True) -> discord.Embed:
    """A one-line reply: green for success, red for a refusal or failure."""
    return discord.Embed(
        description=clamp(message, EMBED_DESCRIPTION_LIMIT, empty="Done."),
        color=SUCCESS if ok else DANGER,
    )


def actor_block(user_id: int | None, user: discord.abc.User | None = None) -> str:
    """``**name**`` over ```id```, the mod bot's identity block (mention if unnamed)."""
    if user_id is None:
        return "*unidentified*"
    if user is not None:
        return f"{user.mention}\n`{user_id}`"
    return f"<@{user_id}>\n`{user_id}`"


def incident_embed(
    *,
    action: ActionKey | str,
    title: str,
    color: int,
    description: str,
    actor_id: int | None = None,
    actor: discord.abc.User | None = None,
    fields: list[tuple[str, str, bool]] | None = None,
    footer: str | None = None,
) -> discord.Embed:
    """A compact alert: icon + title on the author line, avatar thumbnail, fields."""
    style = style_for(action)
    embed = discord.Embed(
        description=clamp(description, EMBED_DESCRIPTION_LIMIT),
        color=color,
        timestamp=discord.utils.utcnow(),
    )
    embed.set_author(name=f"{style.icon}  {title}", icon_url=brand_icon())
    if actor is not None:
        avatar = getattr(getattr(actor, "display_avatar", None), "url", None)
        if avatar:
            embed.set_thumbnail(url=avatar)
    if actor_id is not None:
        embed.add_field(name="Member", value=actor_block(actor_id, actor), inline=True)
    for name, value, inline in fields or []:
        embed.add_field(name=name, value=clamp(value), inline=inline)
    embed.set_footer(text=f"{footer}  •  {BRAND}" if footer else BRAND, icon_url=brand_icon())
    return embed


# ---------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------
class ConfirmView(discord.ui.View):
    """Confirm / Cancel for a dangerous action; only the invoker may answer.

    Await :meth:`wait` and then read :attr:`confirmed` (``None`` = timed out).
    """

    def __init__(
        self,
        author_id: int,
        *,
        confirm_label: str = "Confirm",
        confirm_style: discord.ButtonStyle = discord.ButtonStyle.danger,
        timeout: float = 45.0,
    ) -> None:
        super().__init__(timeout=timeout)
        self.author_id = author_id
        self.confirmed: bool | None = None
        self.message: discord.Message | None = None
        self.confirm.label = confirm_label
        self.confirm.style = confirm_style

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                embed=notice("Only the person who ran this command can answer it.", ok=False),
                ephemeral=True,
            )
            return False
        return True

    def _disable_all(self) -> None:
        for child in self.children:
            child.disabled = True

    async def on_timeout(self) -> None:
        self._disable_all()
        if self.message is not None:
            try:
                await self.message.edit(view=self)
            except discord.HTTPException:
                pass

    @discord.ui.button(label="Confirm", style=discord.ButtonStyle.danger)
    async def confirm(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        self.confirmed = True
        self._disable_all()
        self.stop()
        await interaction.response.edit_message(view=self)

    @discord.ui.button(label="Cancel", style=discord.ButtonStyle.secondary)
    async def cancel(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        self.confirmed = False
        self._disable_all()
        self.stop()
        await interaction.response.edit_message(view=self)


class PagedView(discord.ui.View):
    """Previous / Next over a list of pre-rendered embeds, like the mod bot's cases."""

    def __init__(self, author_id: int, pages: list[discord.Embed], *, timeout: float = 120.0):
        super().__init__(timeout=timeout)
        self.author_id = author_id
        self.pages = pages
        self.page = 0
        self.message: discord.Message | None = None
        self._sync_buttons()

    @property
    def last_page(self) -> int:
        return max(0, len(self.pages) - 1)

    def current(self) -> discord.Embed:
        return self.pages[self.page]

    def _sync_buttons(self) -> None:
        self.previous_button.disabled = self.page <= 0
        self.next_button.disabled = self.page >= self.last_page

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.author_id:
            await interaction.response.send_message(
                embed=notice("Only the person who ran this command can page through it.", ok=False),
                ephemeral=True,
            )
            return False
        return True

    async def on_timeout(self) -> None:
        self.previous_button.disabled = True
        self.next_button.disabled = True
        if self.message is not None:
            try:
                await self.message.edit(view=self)
            except discord.HTTPException:
                pass

    @discord.ui.button(label="Previous", style=discord.ButtonStyle.secondary)
    async def previous_button(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        self.page = max(0, self.page - 1)
        self._sync_buttons()
        await interaction.response.edit_message(embed=self.current(), view=self)

    @discord.ui.button(label="Next", style=discord.ButtonStyle.secondary)
    async def next_button(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        self.page = min(self.last_page, self.page + 1)
        self._sync_buttons()
        await interaction.response.edit_message(embed=self.current(), view=self)
