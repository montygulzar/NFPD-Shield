"""Buttons on a quarantine alert: Release, Release & trust, Keep quarantined.

The alert lands in a channel many people can read, so the buttons are the one
place where authority matters: every press is re-checked on the server with
:func:`shield.commands.authz.authorize` (owner only) and written to
``command_audit``, exactly like a slash command. Showing a button to someone
grants them nothing.

They are *persistent*: each button's ``custom_id`` carries the action and the
member (``shield:q:release:1234``), and :class:`QuarantineButton` is registered
once at start-up with ``bot.add_dynamic_items``. discord.py rebuilds the item
from the ``custom_id`` when a press arrives, so an alert posted yesterday still
works after a restart or redeploy - with no state kept in memory or the database.
"""

from __future__ import annotations

import discord

from shield import ui
from shield.commands.authz import Authority, authorize, deny
from shield.enforcement.release import release_member
from shield.observability.logging import get_logger

log = get_logger("views")

_ACTIONS: dict[str, tuple[str, discord.ButtonStyle, str]] = {
    "release": ("Release", discord.ButtonStyle.success, "\U0001F513"),
    "trust": ("Release & trust", discord.ButtonStyle.primary, "\U0001F6E1️"),
    "keep": ("Keep quarantined", discord.ButtonStyle.secondary, "\U0001F512"),
}


class QuarantineButton(
    discord.ui.DynamicItem[discord.ui.Button],
    template=r"shield:q:(?P<action>release|trust|keep):(?P<member>[0-9]+)",
):
    def __init__(self, action: str, member_id: int) -> None:
        label, style, emoji = _ACTIONS[action]
        super().__init__(
            discord.ui.Button(
                label=label,
                style=style,
                emoji=emoji,
                custom_id=f"shield:q:{action}:{member_id}",
            )
        )
        self.action = action
        self.member_id = int(member_id)

    @classmethod
    async def from_custom_id(  # noqa: ANN206
        cls, interaction: discord.Interaction, item: discord.ui.Button, match, /  # noqa: ANN001
    ):
        return cls(match["action"], int(match["member"]))

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        result = await authorize(
            interaction,
            Authority.OWNER,
            command=f"shield alert {self.action}",
            parameters={"member": self.member_id},
        )
        if not result.allowed:
            await deny(interaction, result)
            return False
        return True

    async def callback(self, interaction: discord.Interaction) -> None:
        # Acknowledge inside Discord's 3-second window; releasing makes several calls.
        await interaction.response.defer()
        guild = interaction.guild
        who = interaction.user.mention

        if self.action == "keep":
            outcome = f"Confirmed by {who} • stays quarantined"
            summary = "Left quarantined. The buttons are gone; `/shield release` still works."
            colour = ui.MUTED
            ok = True
        else:
            result = await release_member(
                interaction.client,
                guild,
                self.member_id,
                moderator_id=int(interaction.user.id),
                trust=self.action == "trust",
            )
            verb = "Released and trusted" if self.action == "trust" else "Released"
            outcome = f"{verb} by {who}"
            summary = result.summary()
            colour = ui.SUCCESS if result.ok else ui.WARNING
            ok = result.ok

        message = getattr(interaction, "message", None)
        embeds = list(getattr(message, "embeds", None) or [])
        if embeds:
            resolved = discord.Embed.from_dict(embeds[0].to_dict())
            resolved.colour = colour
            resolved.add_field(name="Resolved", value=outcome, inline=False)
            await interaction.edit_original_response(embed=resolved, view=None)
        await interaction.followup.send(embed=ui.notice(summary, ok=ok), ephemeral=True)


def quarantine_view(member_id: int) -> discord.ui.View:
    """The three-button row attached to a quarantine alert."""
    view = discord.ui.View(timeout=None)
    for action in _ACTIONS:
        view.add_item(QuarantineButton(action, member_id))
    return view
