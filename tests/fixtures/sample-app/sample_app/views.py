"""HTML rendering for the profile card (synthetic demo code)."""

import html


def render_profile_card(user: dict) -> str:
    name = html.escape(user["name"])
    joined = html.escape(user["joined"])
    return f"<div class='card'><h2>{name}</h2><p>Member since: {joined}</p></div>"
