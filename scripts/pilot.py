#!/usr/bin/env python3
"""Isolated local-only K-12 Asset Guardian security pilot. Never a production launcher."""
import argparse
import json
import os
from pathlib import Path
import secrets
import sys
from datetime import datetime, timedelta, timezone

ROOT = Path(__file__).resolve().parents[1]
PILOT_DIR = ROOT / ".guardian-pilot"
CONFIG = PILOT_DIR / "pilot.json"
DATABASE = PILOT_DIR / "guardian-pilot.db"
PORT = 8765
BASE_URL = f"http://127.0.0.1:{PORT}"
BROWSER_URL = f"http://localhost:{PORT}"
EMAILS = (("north-admin@example.org", "North", True),
          ("north-tech@example.org", "North", False),
          ("south-admin@example.org", "South", True),
          ("south-tech@example.org", "South", False))


def private_paths():
    # Refuse redirects to other files, including existing external databases.
    if PILOT_DIR.is_symlink() or CONFIG.is_symlink() or DATABASE.is_symlink():
        raise SystemExit("Pilot path is a symbolic link; refusing to continue.")
    if PILOT_DIR.exists() and not PILOT_DIR.is_dir():
        raise SystemExit("Pilot path must be a private directory.")
    if PILOT_DIR.exists() and os.name == "posix":
        os.chmod(PILOT_DIR, 0o700)


def load_config():
    private_paths()
    if not CONFIG.is_file() or not DATABASE.is_file():
        raise SystemExit("Pilot is not initialized (or is incomplete). Run init; preserve any partial files for review.")
    if os.name == "posix":
        os.chmod(CONFIG, 0o600)
        os.chmod(DATABASE, 0o600)
    conf = json.loads(CONFIG.read_text(encoding="utf-8"))
    if conf.get("format") != 1 or len(conf.get("jwt_secret", "")) < 32 or not conf.get("instance_id"):
        raise SystemExit("Not a recognized pilot configuration.")
    return conf


def isolated_env(config, inherited=None):
    """Never inherit deployment database, OAuth, integration, signing or SMTP settings."""
    env = {k: v for k, v in (os.environ if inherited is None else inherited).items()
           if not (k.upper().startswith(("JWT_", "GOOGLE_", "SMTP_", "SYSLOG_"))
                   or k.upper() in {"DATABASE_URL", "CUSTOMER_ID", "ENVIRONMENT", "APP_NAME"})}
    env.update({
        "ENVIRONMENT": "development",
        "APP_NAME": "K-12 Asset Guardian | Local Pilot",
        "DATABASE_URL": "sqlite:///" + DATABASE.as_posix(),
        "JWT_SECRET": config["jwt_secret"],
        "JWT_ISSUER": "k12-asset-guardian-local-pilot:" + config["instance_id"],
        "JWT_AUDIENCE": "k12-asset-guardian-local-pilot-api",
        "JWT_EXP_MINUTES": "30",
        "SMTP_HOST": "",
    })
    return env


def prepare_app(config):
    private_paths()
    env = isolated_env(config)
    os.environ.clear()
    os.environ.update(env)
    sys.path.insert(0, str(ROOT / "backend"))


def write_private_config(config):
    # Exclusive creation; never overwrite existing credentials or configuration.
    fd = os.open(CONFIG, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump(config, file, indent=2)
        file.write("\n")


def init():
    private_paths()
    if CONFIG.exists() and DATABASE.exists():
        load_config()
        print("Pilot already exists. Existing data and generated credentials were preserved.")
        return
    if CONFIG.exists() or DATABASE.exists():
        raise SystemExit("Partial pilot exists. Back up and move the pilot directory before creating a fresh one.")
    PILOT_DIR.mkdir(mode=0o700, exist_ok=True)
    config = {"format": 1, "instance_id": secrets.token_hex(16), "jwt_secret": secrets.token_hex(32),
              "accounts": [], "schools": {}}
    prepare_app(config)
    from app.database import initialize_schema, SessionLocal
    from app.models import School, User, Device, Alert
    from app.auth import hash_password
    from app.audit import record

    # Import models before schema creation; this is a fresh, isolated SQLite file only.
    initialize_schema()
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    with SessionLocal.begin() as db:
        for campus, name in (("North", "Pilot North Academy"), ("South", "Pilot South Academy")):
            school = School(name=name, district="Fictional Pilot District", customer_code=f"PILOT-{campus.upper()}")
            db.add(school); db.flush()
            info = {"id": school.id, "name": name, "device_ids": []}
            config["schools"][campus] = info
            admin_id = None
            for email, member_school, is_admin in EMAILS:
                if member_school != campus:
                    continue
                password = secrets.token_urlsafe(24)
                user = User(school_id=school.id, email=email, hashed_password=hash_password(password),
                            is_admin=is_admin, is_active=True)
                db.add(user); db.flush()
                config["accounts"].append({"email":email, "password":password, "school_id":school.id,
                                           "school":name, "role":"Administrator" if is_admin else "Technician"})
                if is_admin:
                    admin_id = user.id
                record(db, school_id=school.id, actor_id=None, action="pilot.user_seeded",
                       resource_type="user", resource_id=user.id)
            for n in range(1, 7):
                status = {4:"offline", 5:"repair", 6:"retired"}.get(n,"online")
                asset = f"PILOT-{campus[0]}-{n:03d}"
                device = Device(school_id=school.id, asset_tag=asset, serial_number=f"SYNTHETIC-{asset}",
                                device_name=f"Demo device {n}", device_type="Staff laptop" if n == 6 else "Chromebook",
                                assigned_to="", status=status, is_online=status=="online",
                                battery_percent=12 if n == 4 else 65+n*3, last_seen=now-timedelta(minutes=90 if n>=4 else 5))
                db.add(device); db.flush()
                info["device_ids"].append(device.id)
                record(db, school_id=school.id, actor_id=admin_id, action="pilot.device_seeded",
                       resource_type="device", resource_id=device.id)
                if n in {4,5}:
                    alert = Alert(school_id=school.id, device_id=device.id, alert_type="offline" if n==4 else "maintenance",
                                  title="Synthetic offline alert" if n==4 else "Synthetic repair alert",
                                  severity="medium", message=f"Pilot fixture: {asset} requires review.")
                    db.add(alert); db.flush()
                    record(db, school_id=school.id, actor_id=admin_id, action="pilot.alert_seeded",
                           resource_type="alert", resource_id=alert.id)
    write_private_config(config)
    if os.name == "posix":
        os.chmod(DATABASE, 0o600)
    print("Initialized isolated pilot: 2 fictional schools, 4 accounts, 12 devices and 4 alerts.")
    print("Google OAuth, inventory sync and SMTP are disabled. No real data loaded.")
    print("Next: python scripts/pilot.py credentials   (show local demo login passwords)")
    print("Then: python scripts/pilot.py serve")


def status(config):
    print("Local pilot:", BROWSER_URL + "/__pilot")
    print("Database:", DATABASE)
    print("Google Workspace / inventory connector / mail: disabled")
    for school in config["schools"].values():
        print(f"School {school['id']}: {school['name']} ({len(school['device_ids'])} seeded devices)")
    for account in config["accounts"]:
        print(f"{account['email']} | {account['role']} | {account['school']}")


def credentials(config):
    print("LOCAL SYNTHETIC DEMO CREDENTIALS — do not use outside this sandbox.")
    for account in config["accounts"]:
        print(f"{account['email']}  |  {account['role']}  |  {account['school']}\n    {account['password']}")


def serve(config):
    prepare_app(config)
    from app.main import app
    from fastapi.responses import FileResponse, JSONResponse
    import uvicorn
    ui = ROOT / "scripts" / "pilot_ui"
    headers = {"Cache-Control":"no-store", "Referrer-Policy":"no-referrer",
               "X-Content-Type-Options":"nosniff", "Content-Security-Policy":
               "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}

    @app.get("/__pilot", include_in_schema=False)
    def console():
        return FileResponse(ui / "index.html", media_type="text/html", headers=headers)

    @app.get("/__pilot/console.css", include_in_schema=False)
    def console_css():
        return FileResponse(ui / "console.css", media_type="text/css", headers=headers)

    @app.get("/__pilot/console.js", include_in_schema=False)
    def console_js():
        return FileResponse(ui / "console.js", media_type="application/javascript", headers=headers)

    @app.get("/__pilot/health", include_in_schema=False)
    def pilot_health():
        # Only nonsecret synthetic fixture metadata; no passwords or signing secrets.
        return JSONResponse({"environment":"local-pilot", "instance_id":config["instance_id"],
                             "schools":config["schools"], "accounts":[
                                 {k:v for k,v in a.items() if k!="password"} for a in config["accounts"]],
                             "google_enabled":False}, headers=headers)

    # Never expose to LAN/Internet; no access log containing query strings.
    print("Open", BROWSER_URL + "/__pilot", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=PORT, access_log=False)


def smoke(config):
    import requests
    client = requests.Session()
    client.trust_env = False
    checks = 0

    def request(method, path, expected, **kwargs):
        nonlocal checks
        try:
            r=client.request(method, BASE_URL+path, timeout=8, allow_redirects=False, **kwargs)
        except requests.RequestException:
            raise SystemExit("Could not reach the local pilot. Start it with 'python scripts/pilot.py serve'.") from None
        if r.status_code != expected:
            raise SystemExit(f"FAIL {method} {path}: expected {expected}, received {r.status_code}")
        checks += 1
        return r

    health=request("GET","/__pilot/health",200).json()
    if health.get("instance_id")!=config["instance_id"] or health.get("environment")!="local-pilot":
        raise SystemExit("Wrong application instance on the pilot port. Refusing to send credentials.")
    request("GET","/__pilot",200)
    request("GET","/auth/google/sign-in",503)
    request("GET","/devices",401)
    for user in config["accounts"]:
        token=request("POST","/auth/login",200,data={"username":user["email"],"password":user["password"]}).json()["access_token"]
        h={"Authorization":"Bearer "+token}
        profile=request("GET","/me",200,headers=h).json()
        if profile["school_id"]!=user["school_id"] or profile["is_admin"]!=(user["role"]=="Administrator"):
            raise SystemExit("FAIL: incorrect user membership or role")
        schools=request("GET","/schools",200,headers=h).json()
        devices=request("GET","/devices",200,headers=h).json()
        alerts=request("GET","/alerts",200,headers=h).json()
        if [s["id"] for s in schools]!=[user["school_id"]] or not devices or any(
            item["school_id"]!=user["school_id"] for item in devices+alerts):
            raise SystemExit("FAIL: school isolation")
        other=next(s for s in config["schools"].values() if s["id"]!=user["school_id"])
        request("GET",f"/devices/{other['device_ids'][0]}",404,headers=h)
        request("PATCH",f"/devices/{other['device_ids'][0]}",404,headers=h,json={"status":"retired"})
        request("POST","/devices",403,headers=h,json={"school_id":other["id"],
                "asset_tag":"DENIED-PILOT-PROBE", "serial_number":"DENIED-PILOT-PROBE"})
        audit=request("GET","/audit",200 if user["role"]=="Administrator" else 403,headers=h)
        if user["role"]=="Administrator" and any(row["school_id"]!=user["school_id"] for row in audit.json()):
            raise SystemExit("FAIL: audit isolation")
        print(f"PASS {user['email']}: authenticated, scoped devices/alerts, cross-school denial, role-based audit")
    print(f"PASS {checks} live HTTP status checks; school memberships and record scopes verified.")
    print("Google OAuth remains disabled; this is not a live Google sign-in test.")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("init","status","credentials","serve","smoke"))
    args=parser.parse_args()
    if args.command=="init":
        init()
    else:
        config=load_config()
        {"status":status,"credentials":credentials,"serve":serve,"smoke":smoke}[args.command](config)


if __name__=="__main__":
    main()
