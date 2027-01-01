"""All integration tests override deployment settings before app imports."""
import os
import secrets
import tempfile
from pathlib import Path

_db_dir = tempfile.TemporaryDirectory()
os.environ["DATABASE_URL"] = "sqlite:///" + str(Path(_db_dir.name, "test.db"))
os.environ["JWT_SECRET"] = secrets.token_hex(32)
for key in ("GOOGLE_SCHOOL_ID", "GOOGLE_CUSTOMER_ID", "GOOGLE_OAUTH_CLIENT_ID",
            "GOOGLE_OAUTH_CLIENT_SECRET", "GOOGLE_OAUTH_REDIRECT_URI"):
    os.environ.pop(key, None)
os.environ["ENVIRONMENT"] = "test"
