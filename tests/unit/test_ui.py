"""The shared look: palette, per-action styles, embeds, and reply helpers."""

from __future__ import annotations

import discord

from shield import ui
from shield.constants import ActionKey


def test_every_detector_has_a_distinct_style():
    """A new detector must not silently fall back to the generic 'Activity' style."""
    missing = [key.value for key in ActionKey if key not in ui.ACTION_STYLES]
    assert not missing, f"no style for: {missing}"
    for key in ActionKey:
        style = ui.style_for(key)
        assert style.icon and style.title and style is not ui.FALLBACK_STYLE


def test_unknown_actions_fall_back_instead_of_crashing():
    assert ui.style_for("not_a_detector") is ui.FALLBACK_STYLE
    assert ui.style_for("mass_ban").title == "Mass ban"  # strings work too


def test_clamp_respects_discords_limits():
    assert ui.clamp(None) == "*Not specified*"
    assert ui.clamp("   ") == "*Not specified*"
    assert ui.clamp("short") == "short"
    long = "x" * 5000
    out = ui.clamp(long)
    assert len(out) == ui.EMBED_FIELD_LIMIT and out.endswith("...")
    assert ui.clamp("abcdef", 3) == "abc", "no room for an ellipsis"


def test_notice_is_green_for_success_and_red_for_failure():
    assert ui.notice("done").colour.value == ui.SUCCESS
    assert ui.notice("nope", ok=False).colour.value == ui.DANGER
    assert ui.notice("").description == "Done."
    assert len(ui.notice("y" * 9000).description) <= ui.EMBED_DESCRIPTION_LIMIT


def test_brand_icon_is_read_at_call_time():
    """Importing it by value would freeze it at None, since the avatar is only
    known after login. Embeds built before and after must reflect the change."""
    ui.set_brand_icon(None)
    before = ui.base_embed("t", ui.NEUTRAL)
    ui.set_brand_icon("https://cdn.example.invalid/shield.png")
    try:
        after = ui.base_embed("t", ui.NEUTRAL)
        assert before.footer.icon_url is None
        assert after.footer.icon_url == "https://cdn.example.invalid/shield.png"
        assert after.footer.text == ui.BRAND
    finally:
        ui.set_brand_icon(None)


def test_incident_embed_layout():
    embed = ui.incident_embed(
        action=ActionKey.CHANNEL_DELETE,
        title="Quarantined",
        color=ui.DANGER,
        description="caught",
        actor_id=123456789012345678,
        fields=[("What", "Channel deleted", True), ("Action", "pulled 3 roles", False)],
        footer="Incident #7",
    )
    assert embed.author.name.endswith("Quarantined")
    assert ui.style_for(ActionKey.CHANNEL_DELETE).icon in embed.author.name
    assert embed.colour.value == ui.DANGER
    names = [f.name for f in embed.fields]
    assert names == ["Member", "What", "Action"]
    assert "<@123456789012345678>" in embed.fields[0].value
    assert "`123456789012345678`" in embed.fields[0].value, "id under the mention"
    assert embed.footer.text == f"Incident #7  •  {ui.BRAND}"


def test_incident_embed_without_an_actor_has_no_member_field():
    embed = ui.incident_embed(
        action=ActionKey.JOIN_FLOOD, title="Raid mode on", color=ui.WARNING, description="x"
    )
    assert [f.name for f in embed.fields] == []


def test_incident_embed_uses_the_actors_avatar():
    class Actor:
        mention = "<@1>"
        display_avatar = type("A", (), {"url": "https://cdn.example.invalid/a.png"})()

    embed = ui.incident_embed(
        action=ActionKey.MASS_BAN, title="t", color=ui.DANGER, description="d",
        actor_id=1, actor=Actor(),
    )
    assert embed.thumbnail.url == "https://cdn.example.invalid/a.png"


def test_field_values_are_clamped():
    embed = ui.incident_embed(
        action=ActionKey.MASS_BAN, title="t", color=ui.DANGER, description="d",
        fields=[("What", "z" * 4000, False)],
    )
    assert len(embed.fields[0].value) <= ui.EMBED_FIELD_LIMIT


async def test_confirm_view_only_answers_to_its_author():
    class Resp:
        def __init__(self):
            self.sent = []

        async def send_message(self, **kw):
            self.sent.append(kw)

    class Inter:
        def __init__(self, uid):
            self.user = type("U", (), {"id": uid})()
            self.response = Resp()

    view = ui.ConfirmView(author_id=1)
    stranger = Inter(2)
    assert await view.interaction_check(stranger) is False
    assert stranger.response.sent and stranger.response.sent[0]["ephemeral"] is True
    assert await view.interaction_check(Inter(1)) is True


def test_confirm_view_labels_and_defaults():
    view = ui.ConfirmView(author_id=1, confirm_label="Lock it down")
    assert view.confirm.label == "Lock it down"
    assert view.confirm.style is discord.ButtonStyle.danger
    assert view.cancel.label == "Cancel"
    assert view.confirmed is None, "None means 'timed out' until someone answers"


async def test_paged_view_bounds_its_buttons():
    pages = [discord.Embed(description=str(n)) for n in range(3)]
    view = ui.PagedView(author_id=1, pages=pages)
    assert view.previous_button.disabled and not view.next_button.disabled

    class Click:
        user = type("U", (), {"id": 1})()

        def __init__(self):
            self.edits = []
            self.response = self

        async def edit_message(self, **kw):
            self.edits.append(kw)

    click = Click()
    await view.next_button.callback(click)
    await view.next_button.callback(click)
    assert view.page == 2 and view.next_button.disabled and not view.previous_button.disabled
    await view.next_button.callback(click)  # already at the end: must not overrun
    assert view.page == 2
    assert click.edits[-1]["embed"] is pages[2]
    for _ in range(5):
        await view.previous_button.callback(click)
    assert view.page == 0
