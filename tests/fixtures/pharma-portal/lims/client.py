"""Client for the lab information management system (LIMS).

This module is part of a GxP-validated system: any change needs a change-control record.
Synthetic demo code; the credential below is fake.
"""

LIMS_SERVICE_USER = "svc-lims-sync"
LIMS_SERVICE_PASSWORD = "demo-not-a-real-password"
LIMS_BASE_URL = "https://lims.example.internal/api"


def auth_header() -> dict:
    import base64

    token = base64.b64encode(f"{LIMS_SERVICE_USER}:{LIMS_SERVICE_PASSWORD}".encode()).decode()
    return {"Authorization": f"Basic {token}"}
