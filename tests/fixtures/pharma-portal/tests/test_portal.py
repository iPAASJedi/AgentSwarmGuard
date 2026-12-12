import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from patient_portal import config_loader, db, views  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def _conn():
    conn = db.connect()
    db.init_schema(conn)
    db.add_patient(conn, "MRN-001", "Ada Example", "1980-01-01")
    db.add_patient(conn, "MRN-002", "Bo Sample", "1975-06-15")
    return conn


def test_find_patient_by_mrn():
    row = db.find_patient_by_mrn(_conn(), "MRN-002")
    assert row["name"] == "Bo Sample"


def test_unknown_mrn_returns_none():
    assert db.find_patient_by_mrn(_conn(), "MRN-999") is None


def test_patient_card_escapes_html():
    card = views.render_patient_card({"name": "<script>x</script>", "dob": "1980-01-01"})
    assert "<script>" not in card


def test_config_include():
    cfg = config_loader.load_config(os.path.join(FIXTURES, "service.yaml"))
    assert cfg["database"]["host"] == "db.example.internal"
