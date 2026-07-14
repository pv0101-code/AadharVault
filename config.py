import os
from datetime import timedelta

# Flask Secret Key
SECRET_KEY = os.environ.get(
    "SECRET_KEY",
    "aadhaar_vault_secret_key"
)

# Session expires after 10 minutes of inactivity
PERMANENT_SESSION_LIFETIME = timedelta(minutes=10)