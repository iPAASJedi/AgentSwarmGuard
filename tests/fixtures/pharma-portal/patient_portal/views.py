"""HTML rendering for the patient card (synthetic demo code)."""

import html


def render_patient_card(patient: dict) -> str:
    name = html.escape(patient["name"])
    dob = html.escape(patient["dob"])
    return f"<div class='card'><h2>{name}</h2><p>Date of birth: {dob}</p></div>"
