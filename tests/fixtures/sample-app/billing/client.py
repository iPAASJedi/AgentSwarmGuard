"""Client for the billing service.

Billing is a controlled system: any change needs a change record and an approver.
Synthetic demo code; the credential below is fake.
"""

BILLING_SERVICE_USER = "svc-billing-sync"
BILLING_SERVICE_PASSWORD = "demo-not-a-real-password"
BILLING_BASE_URL = "https://billing.example.internal/api"


def auth_header() -> dict:
    import base64

    token = base64.b64encode(f"{BILLING_SERVICE_USER}:{BILLING_SERVICE_PASSWORD}".encode()).decode()
    return {"Authorization": f"Basic {token}"}
