"""Integration tests using a disposable SQLite database and synthetic accounts."""
import os
import secrets
import tempfile
from pathlib import Path
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from jose import jwt

_db_dir = tempfile.TemporaryDirectory()
os.environ["DATABASE_URL"] = "sqlite:///" + str(Path(_db_dir.name, "test.db"))
os.environ["JWT_SECRET"] = secrets.token_hex(32)
os.environ.pop("GOOGLE_SCHOOL_ID", None)
os.environ.pop("GOOGLE_CUSTOMER_ID", None)

from app.main import app
from app.auth import hash_password, create_access_token
from app.api_keys import digest_key, generate_key
from app.config import settings, Settings
from app.database import SessionLocal, Base, engine
from app.models import User, School, SchoolApiKey, Device, DeviceNetworkIdentity, Event, Alert

PASSWORD = "Synthetic-test-password!"
client = TestClient(app)
@pytest.fixture(scope="module")
def tenants():
    with SessionLocal.begin() as db:
        a, b = School(name="Test School A"), School(name="Test School B")
        db.add_all([a,b]); db.flush()
        hashed = hash_password(PASSWORD)
        users = [User(school_id=school.id, email=email, hashed_password=hashed, is_admin=admin)
                 for school, email, admin in [(a,"a@example.org",True),(a,"tech@example.org",False),(b,"b@example.org",True)]]
        db.add_all(users); db.flush()
        raw = generate_key()
        key = SchoolApiKey(school_id=a.id, key=digest_key(raw))
        target = Device(school_id=b.id, asset_tag="B-only", serial_number="B-serial", status="online")
        db.add_all([key,target]); db.flush()
        db.add(DeviceNetworkIdentity(device_id=target.id, source="test", ip_address="10.0.0.1", mac_address="00:11:22:33:44:55"))
        db.add(Alert(school_id=b.id, device_id=target.id, alert_type="security", title="B-only", severity="medium"))
        return {"a":a.id, "b":b.id, "admin_a":users[0].id, "tech":users[1].id, "admin_b":users[2].id,
                "key":raw, "key_id":key.id, "target":target.id}


def auth(user_id):
    return {"Authorization": "Bearer " + create_access_token(user_id)}


def test_missing_weak_secret():
    with patch.dict(os.environ, {"JWT_SECRET":"short"}):
        with pytest.raises(ValueError):
            Settings()


def test_login_and_token(tenants):
    response = client.post("/auth/login", data={"username":"A@example.org", "password":PASSWORD})
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    token = response.json()["access_token"]
    claims = jwt.get_unverified_claims(token)
    assert claims["sub"] == str(tenants["admin_a"])
    assert "password" not in claims and "is_admin" not in claims
    profile = client.get("/me", headers={"Authorization":"Bearer "+token})
    assert profile.status_code == 200
    assert profile.json()["school_id"] == tenants["a"]
    assert "hashed_password" not in profile.json()


def test_bad_credentials(tenants):
    for email in ["a@example.org", "absent@example.org"]:
        assert client.post("/auth/login",data={"username":email,"password":"wrong"}).status_code == 401
    assert client.post("/auth/login",params={"email":"a@example.org","password":PASSWORD}).status_code == 422


def test_token_rejection(tenants):
    assert client.get("/me").status_code == 401
    valid = jwt.get_unverified_claims(create_access_token(tenants["admin_a"]))
    secret = settings.jwt_secret.get_secret_value()
    for claims in [{**valid,"sub":"invalid"}, {**valid,"aud":"another-service"},
                   {**valid,"exp":datetime.now(timezone.utc)-timedelta(minutes=5)},
                   {k:v for k,v in valid.items() if k!="exp"}]:
        token = jwt.encode(claims,secret,algorithm="HS256")
        assert client.get("/me",headers={"Authorization":"Bearer "+token}).status_code == 401
    token = jwt.encode(valid,"incorrect-secret",algorithm="HS256")
    assert client.get("/me",headers={"Authorization":"Bearer "+token}).status_code == 401


def test_disabled_account(tenants):
    with SessionLocal.begin() as db:
        db.get(User, tenants["tech"]).is_active = False
    try:
        assert client.get("/me",headers=auth(tenants["tech"])).status_code == 401
        assert client.post("/auth/login",data={"username":"tech@example.org","password":PASSWORD}).status_code == 401
    finally:
        with SessionLocal.begin() as db:
            db.get(User, tenants["tech"]).is_active = True


def test_registration_is_scoped(tenants):
    p = {"school_id":tenants["a"],"email":"new@example.org","password":PASSWORD,"is_admin":False}
    assert client.post("/auth/register",json=p).status_code == 401
    assert client.post("/auth/register",json=p,headers=auth(tenants["tech"])).status_code == 403
    assert client.post("/auth/register",json={**p,"is_admin":True},headers=auth(tenants["admin_a"])).status_code == 403
    assert client.post("/auth/register",json={**p,"school_id":tenants["b"]},headers=auth(tenants["admin_a"])).status_code == 403
    r=client.post("/auth/register",json=p,headers=auth(tenants["admin_a"]))
    assert r.status_code == 201, r.text
    assert r.json()["is_admin"] is False
    with SessionLocal() as db:
        row = db.query(User).filter_by(email=p["email"]).one()
        assert row.hashed_password != PASSWORD and row.school_id == tenants["a"]


def test_validation_does_not_echo_password(tenants):
    password = "short-secret"
    r = client.post("/auth/register",json={"school_id":tenants["a"],"email":"not-email",
                     "password":password},headers=auth(tenants["admin_a"]))
    assert r.status_code == 422 and password not in r.text


def test_school_isolation(tenants):
    assert client.get("/schools").status_code == 401
    assert client.post("/schools",json={"name":"Unapproved"}).status_code == 405
    r=client.get("/schools",headers=auth(tenants["admin_a"]))
    assert [x["id"] for x in r.json()] == [tenants["a"]]


def test_device_isolation_and_audit(tenants):
    a = auth(tenants["admin_a"])
    t = auth(tenants["tech"])
    b = auth(tenants["admin_b"])
    payload = {"school_id":tenants["b"],"asset_tag":"unauthorized","serial_number":"new"}
    assert client.post("/devices",json=payload,headers=a).status_code == 403
    assert client.get(f"/devices/{tenants['target']}",headers=a).status_code == 404
    assert client.patch(f"/devices/{tenants['target']}",json={"status":"retired"},headers=a).status_code == 404
    p={**payload,"school_id":tenants["a"],"asset_tag":"A-new"}
    r=client.post("/devices",json=p,headers=t)
    assert r.status_code == 200, r.text
    device_id=r.json()["id"]
    assert client.patch(f"/devices/{device_id}",json={"school_id":tenants["b"]},headers=t).status_code == 422
    assert client.patch(f"/devices/{device_id}",json={"status":"retired"},headers=t).status_code == 200
    assert all(x["school_id"] == tenants["a"] for x in client.get("/devices",headers=a).json())
    assert client.get("/audit",headers=t).status_code == 403
    records=client.get("/audit",headers=a).json()
    assert any(r["action"]=="device.created" and r["actor_id"]==tenants["tech"] and r["resource_id"]==str(device_id) for r in records)
    assert any(r["action"]=="device.updated" and r["resource_id"]==str(device_id) for r in records)
    assert all(r["school_id"]==tenants["a"] for r in records)
    assert all(r["resource_id"]!=str(device_id) or r["resource_type"]!="device" for r in client.get("/audit",headers=b).json())


def test_alert_isolation(tenants):
    a = auth(tenants["admin_a"]); b = auth(tenants["admin_b"])
    alerts=client.get("/alerts",headers=b).json()
    assert len(alerts)==1
    alert_id=alerts[0]["id"]
    assert client.get("/alerts",headers=a).json()==[]
    assert client.post(f"/alerts/{alert_id}/ack",headers=a).status_code==404
    assert client.post(f"/alerts/{alert_id}/ack",headers=b).json()["acknowledged"] is True


def test_ingestion_key_and_fallback_isolation(tenants):
    body={"school_id":tenants["a"],"device":{"ip":"10.0.0.1","mac":"00:11:22:33:44:55"},
          "event":{"type":"web_access","action":"blocked"}}
    headers={"X-API-Key":tenants["key"]}
    for path in ["/ingest/webfilter", "/ingest/goguardian"]:
        assert client.post(path,json=body).status_code==401
        assert client.post(path,json={**body,"school_id":tenants["b"]},headers=headers).status_code==401
        r=client.post(path,json=body,headers=headers)
        assert r.status_code==200, r.text
    with SessionLocal.begin() as db:
        events=db.query(Event).all()
        assert len(events)==2 and all(e.school_id==tenants["a"] and e.device_id is None for e in events)
        key=db.get(SchoolApiKey,tenants["key_id"])
        assert key.key != tenants["key"]
        key.is_active=False
    assert client.post("/ingest/webfilter",json=body,headers=headers).status_code==401


def test_google_fails_closed(tenants):
    endpoint="/connectors/google/chromebooks/sync"
    assert client.post(endpoint,headers=auth(tenants["tech"])).status_code==403
    assert client.post(endpoint,headers=auth(tenants["admin_a"])).status_code==403
    with patch.object(settings,"google_school_id",tenants["a"]), patch.object(settings,"google_customer_id","allowed-customer"), patch("app.main.sync_chromebooks_for_customer") as sync:
        sync.return_value={"synced":0}
        assert client.post(endpoint,headers=auth(tenants["admin_b"])).status_code==403
        assert client.post(endpoint+"?customer_id=other",headers=auth(tenants["admin_a"])).status_code==200
        assert sync.call_args.kwargs["customer_id"]=="allowed-customer"
        assert sync.call_args.kwargs["school_id"]==tenants["a"]


def test_admin_deactivation(tenants):
    with SessionLocal.begin() as db:
        new_user=User(school_id=tenants["a"],email="deactivate@example.org",
                      hashed_password=hash_password(PASSWORD),is_admin=False)
        db.add(new_user)
        db.flush()
        user_id=new_user.id
    assert client.post(f"/users/{user_id}/deactivate",headers=auth(tenants["admin_b"])).status_code==404
    assert client.post(f"/users/{user_id}/deactivate",headers=auth(tenants["tech"])).status_code==403
    assert client.post(f"/users/{tenants['admin_a']}/deactivate",headers=auth(tenants["admin_a"])).status_code==403
    token=auth(user_id)
    assert client.get("/me",headers=token).status_code==200
    r=client.post(f"/users/{user_id}/deactivate",headers=auth(tenants["admin_a"]))
    assert r.status_code==200 and r.json()["is_active"] is False
    assert client.get("/me",headers=token).status_code==401


def test_offline_sweep_scoped(tenants):
    with SessionLocal.begin() as db:
        device=Device(school_id=tenants["a"],asset_tag="A-offline",serial_number="A-offline",
                      status="online",last_seen=datetime.utcnow()-timedelta(hours=1))
        db.add(device)
        db.get(Device,tenants["target"]).last_seen=device.last_seen
        db.flush()
        device_id=device.id
    r=client.post("/ops/offline-sweep",headers=auth(tenants["admin_a"]))
    assert r.status_code==200 and r.json()["devices_marked_offline"]==1
    with SessionLocal() as db:
        assert db.get(Device,device_id).status=="offline"
        assert db.get(Device,tenants["target"]).status=="online"


def test_syslog_parser_auth():
    import sys
    import importlib.util
    parser_dir=Path(__file__).resolve().parents[2]/"syslog_ingest"
    sys.path.insert(0,str(parser_dir))
    try:
        spec=importlib.util.spec_from_file_location("standalone_syslog_app",parser_dir/"main.py")
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        syslog_client=TestClient(module.app)
        token=secrets.token_urlsafe(32)
        with patch.dict(os.environ, {"SYSLOG_INGEST_TOKEN":"","CUSTOMER_ID":""}):
            assert syslog_client.post("/ingest/sonicwall",content="message").status_code==503
        with patch.dict(os.environ, {"SYSLOG_INGEST_TOKEN":token,"CUSTOMER_ID":"allowed"}):
            assert syslog_client.post("/ingest/sonicwall",content="message").status_code==401
            r=syslog_client.post("/ingest/sonicwall",content="a=b",
                                 headers={"X-API-Key":token,"X-Customer-ID":"untrusted"})
            assert r.status_code==200 and r.json()["events"][0]["customer_id"]=="allowed"
    finally:
        sys.path.remove(str(parser_dir))


def test_legacy_schema_fails_closed():
    from sqlalchemy import create_engine, inspect
    from app.database import initialize_schema
    legacy=create_engine("sqlite://")
    try:
        with legacy.begin() as conn:
            conn.exec_driver_sql("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
        with patch("app.database.engine",legacy), pytest.raises(RuntimeError,match="explicit migration required"):
            initialize_schema()
        assert set(inspect(legacy).get_table_names())=={"users"}
    finally:
        legacy.dispose()


def test_google_sync_is_scoped_and_audited(tenants):
    from unittest.mock import MagicMock
    from app.connectors.google_chrome import sync_chromebooks_for_customer
    svc=MagicMock()
    svc.chromeosdevices.return_value.list.return_value.execute.return_value={
        "chromeosdevices":[{"serialNumber":"B-serial","deviceId":"google-1",
                            "annotatedAssetId":"A-google", "lastSync":"2026-01-01T10:00:00Z"}]
    }
    with patch("app.connectors.google_chrome._google_clients",return_value=(svc,None)), SessionLocal() as db:
        result=sync_chromebooks_for_customer(db, tenants["a"], "allowlisted", tenants["admin_a"])
        assert result=={"synced":1}
        assert db.get(Device,tenants["target"]).asset_tag=="B-only"
        device=db.query(Device).filter_by(school_id=tenants["a"],asset_tag="A-google").one()
        device_id=device.id
    history=client.get("/audit",headers=auth(tenants["admin_a"])).json()
    assert any(row["action"]=="device.synced" and row["resource_id"]==str(device_id) for row in history)
