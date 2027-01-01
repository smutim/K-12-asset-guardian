import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("local_guardian_pilot", ROOT / "scripts" / "pilot.py")
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)


def test_isolated_environment_does_not_inherit_deployment_settings():
    config = {"jwt_secret":"synthetic-"+("x"*64), "instance_id":"pilot-123"}
    incoming = {
        "DATABASE_URL":"postgresql://production.example.invalid/db",
        "jwt_secret":"not-the-pilot-secret",
        "JWT_ISSUER":"production",
        "GOOGLE_OAUTH_CLIENT_ID":"not-pilot",
        "google_oauth_client_secret":"not-pilot",
        "GOOGLE_OAUTH_REDIRECT_URI":"https://production.example.invalid/auth/google/callback",
        "GOOGLE_SCHOOL_ID":"8",
        "GOOGLE_SA_JSON_PATH":"/not-pilot/key.json",
        "SMTP_HOST":"smtp.example.invalid",
        "smtp_password":"not-pilot",
        "CUSTOMER_ID":"real",
        "ENVIRONMENT":"production",
        "APP_NAME":"production",
        "PATH":"example",
    }
    result = pilot.isolated_env(config, incoming)
    assert result["DATABASE_URL"] == "sqlite:///" + pilot.DATABASE.as_posix()
    assert result["JWT_SECRET"] == config["jwt_secret"]
    assert result["JWT_ISSUER"].endswith(config["instance_id"])
    assert result["ENVIRONMENT"] == "development"
    assert result["SMTP_HOST"] == ""
    assert result["PATH"] == incoming["PATH"]
    assert not any(k.upper().startswith("GOOGLE_") for k in result)
    assert "smtp_password" not in result and "CUSTOMER_ID" not in result


def test_pilot_paths_are_inside_ignored_local_directory():
    assert pilot.CONFIG.parent == pilot.PILOT_DIR
    assert pilot.DATABASE.parent == pilot.PILOT_DIR
    assert pilot.PILOT_DIR == ROOT / ".guardian-pilot"
    assert ".guardian-pilot/" in (ROOT / ".gitignore").read_text().splitlines()
    assert pilot.BASE_URL == "http://127.0.0.1:8765"
