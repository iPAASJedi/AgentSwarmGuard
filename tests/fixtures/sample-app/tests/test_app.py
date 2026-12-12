import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sample_app import config_loader, db, views  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def _conn():
    conn = db.connect()
    db.init_schema(conn)
    db.add_user(conn, "ada@example.com", "Ada Example", "2020-01-01")
    db.add_user(conn, "bo@example.com", "Bo Sample", "2021-06-15")
    return conn


def test_find_user_by_email():
    row = db.find_user_by_email(_conn(), "bo@example.com")
    assert row["name"] == "Bo Sample"


def test_unknown_email_returns_none():
    assert db.find_user_by_email(_conn(), "nobody@example.com") is None


def test_profile_card_escapes_html():
    card = views.render_profile_card({"name": "<script>x</script>", "joined": "2020-01-01"})
    assert "<script>" not in card


def test_config_include():
    cfg = config_loader.load_config(os.path.join(FIXTURES, "service.yaml"))
    assert cfg["database"]["host"] == "db.example.internal"
