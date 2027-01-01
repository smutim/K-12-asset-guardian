"""OIDC browser integration/security tests. No real Google accounts or network calls."""
import hashlib
import base64
import secrets
import uuid
from datetime import timedelta
from urllib.parse import urlparse, parse_qs
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from app.main import app
from app.config import settings, Settings
from app.auth import hash_password, create_access_token
from app.database import SessionLocal
from app.google_provision import configure_school, approve_user, revoke_user
from app.google_oidc import exchange_code, GoogleAuthenticationError
from app.models import School, User, GoogleIdentity, BrowserSession, GoogleLoginAttempt, AuditRecord
from app.sso_security import digest, utcnow

ORIGIN = "https://guardian.example.org"
CALLBACK = ORIGIN + "/auth/google/callback"
CLIENT_ID = "synthetic-test-client.apps.googleusercontent.com"
CLIENT_SECRET = "synthetic-test-secret"
PASSWORD = "Synthetic-password-12!"
ATTEMPT = "__Host-guardian-google-attempt"
SESSION = "__Host-guardian-google-session"


@pytest.fixture(scope="module")
def password_hash():
    return hash_password(PASSWORD)


@pytest.fixture
def pilot(monkeypatch, password_hash):
    monkeypatch.setattr(settings, "google_oauth_client_id", CLIENT_ID)
    monkeypatch.setattr(settings, "google_oauth_client_secret", SecretStr(CLIENT_SECRET))
    monkeypatch.setattr(settings, "google_oauth_redirect_uri", CALLBACK)
    suffix = uuid.uuid4().hex[:12]
    domain = "school-" + suffix + ".example.org"
    email = "admin@" + domain
    subject = "google-subject-" + suffix
    with SessionLocal.begin() as db:
        a = School(name="SSO A " + suffix)
        b = School(name="SSO B " + suffix)
        db.add_all([a, b]); db.flush()
        configure_school(db, a.id, domain)
        configure_school(db, b.id, domain)  # even same Workspace domain does not grant school access
        user = User(school_id=a.id, email=email, hashed_password=password_hash, is_admin=True)
        unapproved = User(school_id=a.id, email="unapproved@" + domain, hashed_password=password_hash)
        other = User(school_id=b.id, email="other@" + domain, hashed_password=password_hash)
        db.add_all([user, unapproved, other]); db.flush()
        approve_user(db, a.id, email)
        approve_user(db, b.id, other.email)
        data = {"school": a.id, "other_school": b.id, "user": user.id, "email": email, "domain": domain,
                "sub": subject, "unapproved": unapproved.email, "other_email": other.email}
    data["client"] = TestClient(app, base_url=ORIGIN, follow_redirects=False)
    return data


def start(pilot, school=None, client=None):
    client = client or pilot["client"]
    r = client.get("/auth/google/start", params={"school_id":school or pilot["school"]})
    assert r.status_code == 303, r.text
    parsed = urlparse(r.headers["location"])
    assert parsed.netloc == "accounts.google.com"
    params = {k:v[0] for k,v in parse_qs(parsed.query).items()}
    assert params["scope"] == "openid email"
    assert params["code_challenge_method"] == "S256"
    assert params["redirect_uri"] == CALLBACK
    assert params["hd"] == pilot["domain"]
    return r, params


def claims(pilot, params, **overrides):
    return {"iss":"https://accounts.google.com", "aud":CLIENT_ID, "sub":pilot["sub"],
            "email":pilot["email"], "email_verified":True, "nonce":params["nonce"],
            "hd":pilot["domain"], **overrides}


def finish(pilot, params, **overrides):
    with patch("app.google_oidc.exchange_code", return_value=claims(pilot, params, **overrides)) as exchange:
        response = pilot["client"].get("/auth/google/callback", params={"state":params["state"], "code":"synthetic-code"})
        return response, exchange


def sign_in(pilot):
    _, params = start(pilot)
    r, exchange = finish(pilot, params)
    assert r.status_code == 303, r.text
    assert r.headers["location"] == "/auth/google/account"
    assert exchange.call_count == 1
    return pilot["client"].get("/auth/session").json()


def test_config_and_unconfigured_google():
    client = TestClient(app, base_url=ORIGIN)
    assert client.get("/auth/google/sign-in").status_code == 503
    with patch.dict("os.environ", {"GOOGLE_OAUTH_CLIENT_ID": CLIENT_ID}):
        with pytest.raises(ValidationError):
            Settings()
    env = {"GOOGLE_OAUTH_CLIENT_ID":CLIENT_ID,"GOOGLE_OAUTH_CLIENT_SECRET":CLIENT_SECRET,
           "GOOGLE_OAUTH_REDIRECT_URI":"http://guardian.example.org/auth/google/callback","ENVIRONMENT":"production"}
    with patch.dict("os.environ", env):
        with pytest.raises(ValidationError):
            Settings()
    with patch.dict("os.environ", {**env,"GOOGLE_OAUTH_REDIRECT_URI":CALLBACK}):
        assert Settings().google_oauth_redirect_uri == CALLBACK


def test_login_page_pkce_and_cookie_binding(pilot):
    assert pilot["client"].get("/auth/google/sign-in").status_code == 200
    r, params = start(pilot)
    cookie = r.headers["set-cookie"]
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=lax" in cookie
    assert ATTEMPT in cookie and params["state"] not in cookie
    raw_browser = pilot["client"].cookies.get(ATTEMPT)
    with SessionLocal() as db:
        row = db.get(GoogleLoginAttempt, digest(params["state"]))
        assert row.browser_digest == digest(raw_browser)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(row.code_verifier.encode()).digest()).rstrip(b"=").decode()
        assert challenge == params["code_challenge"]
        assert params["nonce"] == row.nonce


def test_successful_sign_in_session_audit_and_csrf(pilot):
    profile = sign_in(pilot)
    assert profile["user"]["email"] == pilot["email"]
    assert profile["user"]["school_id"] == pilot["school"]
    assert profile["user"]["is_admin"] is True
    assert len(profile["csrf_token"]) == 64
    raw = pilot["client"].cookies.get(SESSION)
    assert raw and raw not in str(profile)
    client = pilot["client"]
    assert client.get("/auth/google/account").status_code == 200
    assert client.get("/me").status_code == 200
    assert client.get("/me").headers["cache-control"] == "no-store"
    assert client.get("/auth/session").headers["cache-control"] == "no-store"
    payload = {"school_id":pilot["school"],"asset_tag":"asset","serial_number":"serial"}
    assert client.post("/devices",json=payload).status_code == 403
    assert client.post("/devices",json=payload,headers={"Origin":"https://evil.example.org","X-CSRF-Token":profile["csrf_token"]}).status_code == 403
    assert client.post("/devices",json=payload,headers={"Origin":ORIGIN,"X-CSRF-Token":"f"*64}).status_code == 403
    headers = {"Origin":ORIGIN,"X-CSRF-Token":profile["csrf_token"]}
    assert client.post("/devices",json={**payload,"school_id":pilot["other_school"]},headers=headers).status_code == 403
    assert client.post("/devices",json=payload,headers=headers).status_code == 200
    assert client.get("/me",headers={"Authorization":"Bearer invalid"}).status_code == 401
    with SessionLocal() as db:
        row = db.get(BrowserSession,digest(raw))
        assert row and row.token_digest != raw
        assert db.get(GoogleIdentity,pilot["user"]).subject == pilot["sub"]
        actions = [r.action for r in db.query(AuditRecord).filter_by(school_id=pilot["school"]).all()]
        assert "auth.google_login" in actions and "auth.google_identity_bound" in actions


@pytest.mark.parametrize("field,value", [
    ("iss","https://evil.example.org"), ("aud","another-client"), ("azp","other-client"),
    ("nonce","incorrect"), ("email_verified",False), ("email_verified","true"),
    ("hd",None), ("hd","another.example.org"), ("sub",""), ("email","not-an-email"),
])
def test_wrong_claims_rejected(pilot, field, value):
    _, params = start(pilot)
    r,_ = finish(pilot, params, **{field:value})
    assert r.status_code == 403 and SESSION not in pilot["client"].cookies
    assert pilot["client"].get("/me").status_code == 401


def test_requires_explicit_approval_and_school(pilot):
    _,params = start(pilot)
    assert finish(pilot,params,email=pilot["unapproved"])[0].status_code == 403
    _,params = start(pilot)
    assert finish(pilot,params,email=pilot["other_email"])[0].status_code == 403
    _,params = start(pilot,school=pilot["other_school"])
    assert finish(pilot,params)[0].status_code == 403
    with SessionLocal() as db:
        assert db.get(GoogleIdentity,pilot["user"]).subject is None


def test_browser_binding_wrong_state_replay_and_expiry(pilot):
    _,params = start(pilot)
    cookie = pilot["client"].cookies.get(ATTEMPT)
    alien = TestClient(app,base_url=ORIGIN,follow_redirects=False)
    with patch("app.google_oidc.exchange_code") as exchange:
        assert alien.get("/auth/google/callback",params={"state":params["state"],"code":"x"}).status_code == 403
        assert pilot["client"].get("/auth/google/callback",params={"state":secrets.token_urlsafe(32),"code":"x"}).status_code == 403
        exchange.assert_not_called()
    # Restore the initiating cookie; a wrong callback did not consume the real attempt.
    pilot["client"].cookies.set(ATTEMPT,cookie,domain="guardian.example.org",path="/")
    assert finish(pilot,params)[0].status_code == 303
    pilot["client"].cookies.set(ATTEMPT,cookie,domain="guardian.example.org",path="/")
    with patch("app.google_oidc.exchange_code") as exchange:
        assert pilot["client"].get("/auth/google/callback",params={"state":params["state"],"code":"x"}).status_code == 403
        exchange.assert_not_called()
    _,params = start(pilot)
    with SessionLocal.begin() as db:
        db.get(GoogleLoginAttempt,digest(params["state"])).expires_at=utcnow()-timedelta(seconds=1)
    with patch("app.google_oidc.exchange_code") as exchange:
        assert pilot["client"].get("/auth/google/callback",params={"state":params["state"],"code":"x"}).status_code == 403
        exchange.assert_not_called()


def test_subject_binding_and_rotation(pilot):
    sign_in(pilot)
    first = pilot["client"].cookies.get(SESSION)
    sign_in(pilot)
    second = pilot["client"].cookies.get(SESSION)
    assert first != second
    with SessionLocal() as db:
        assert db.get(BrowserSession,digest(first)) is None
    _,params = start(pilot)
    assert finish(pilot,params,sub="another-subject")[0].status_code == 403
    with SessionLocal() as db:
        assert db.get(GoogleIdentity,pilot["user"]).subject == pilot["sub"]


def test_prebound_subject_and_disabled_user(pilot):
    with SessionLocal.begin() as db:
        approve_user(db,pilot["school"],pilot["email"],subject=pilot["sub"])
    _,params = start(pilot)
    assert finish(pilot,params,sub="other")[0].status_code == 403
    with SessionLocal.begin() as db:
        db.get(User,pilot["user"]).is_active=False
    _,params=start(pilot)
    assert finish(pilot,params)[0].status_code==403


def test_school_policy_blocks_password_and_old_bearer(pilot):
    client=pilot["client"]
    bearer={"Authorization":"Bearer "+create_access_token(pilot["user"])}
    assert client.post("/auth/login",data={"username":pilot["email"],"password":PASSWORD}).status_code == 401
    assert client.get("/me",headers=bearer).status_code == 401
    with SessionLocal.begin() as db:
        configure_school(db,pilot["school"],pilot["domain"],require_sso=False)
    assert client.post("/auth/login",data={"username":pilot["email"],"password":PASSWORD}).status_code==200
    assert client.get("/me",headers=bearer).status_code==200
    with SessionLocal.begin() as db:
        configure_school(db,pilot["school"],pilot["domain"],enabled=False)
    assert client.get("/me",headers=bearer).status_code==401
    assert client.get("/auth/google/start",params={"school_id":pilot["school"]}).status_code==403


def test_logout_revocation_and_audit(pilot):
    profile = sign_in(pilot)
    client=pilot["client"]
    raw = client.cookies.get(SESSION)
    assert client.post("/auth/google/logout").status_code == 403
    r = client.post("/auth/google/logout",data={"csrf":profile["csrf_token"]},headers={"Origin":ORIGIN})
    assert r.status_code == 303 and r.headers["location"] == "/auth/google/sign-in"
    client.cookies.set(SESSION,raw,domain="guardian.example.org",path="/")
    assert client.get("/me").status_code == 401
    with SessionLocal() as db:
        assert db.get(BrowserSession,digest(raw)) is None
        assert db.query(AuditRecord).filter_by(school_id=pilot["school"],action="auth.google_logout").count()==1


@pytest.mark.parametrize("change", ["deactivate","revoke","expire","disable"])
def test_live_session_invalidated(pilot, change):
    sign_in(pilot)
    raw=pilot["client"].cookies.get(SESSION)
    with SessionLocal.begin() as db:
        if change=="deactivate":
            db.get(User,pilot["user"]).is_active=False
        elif change=="revoke":
            revoke_user(db,pilot["school"],pilot["user"])
        elif change=="expire":
            db.get(BrowserSession,digest(raw)).expires_at=utcnow()-timedelta(seconds=1)
        else:
            configure_school(db,pilot["school"],pilot["domain"],enabled=False)
    assert pilot["client"].get("/me").status_code==401
    assert pilot["client"].get("/auth/session").status_code==401


def test_operator_approval_never_changes_school_subject_or_role(pilot):
    with SessionLocal.begin() as db:
        with pytest.raises(ValueError):
            approve_user(db,pilot["other_school"],pilot["email"])
        with pytest.raises(ValueError):
            approve_user(db,pilot["school"],pilot["unapproved"],admin=True)
        approve_user(db,pilot["school"],pilot["email"],subject=pilot["sub"])
        with pytest.raises(ValueError):
            approve_user(db,pilot["school"],pilot["email"],subject="new-subject")
        with pytest.raises(ValueError):
            configure_school(db,pilot["school"],"new-school.example.org")


def test_exchange_uses_fixed_endpoint_and_google_verification(pilot):
    response=MagicMock(status_code=200)
    response.json.return_value={"id_token":"signed-test-token","access_token":"unused","refresh_token":"unused"}
    with patch("app.google_oidc.requests.post",return_value=response) as post, patch(
        "app.google_oidc.id_token.verify_oauth2_token",return_value={"sub":"verified"}) as verify:
        assert exchange_code("code","verifier")=={"sub":"verified"}
        assert post.call_args.args[0]=="https://oauth2.googleapis.com/token"
        assert post.call_args.kwargs["allow_redirects"] is False
        assert post.call_args.kwargs["data"]["code_verifier"]=="verifier"
        assert verify.call_args.args[0]=="signed-test-token"
        assert verify.call_args.args[2]==CLIENT_ID
        verify.side_effect=ValueError("provider details with secrets")
        with pytest.raises(GoogleAuthenticationError):
            exchange_code("code","verifier")


def test_real_signature_and_expiration_verification_with_synthetic_key(pilot):
    # Run the real Google verifier; only Google HTTPS responses are mocked.
    import json
    import time
    import rsa
    from google.auth import crypt, jwt as google_jwt

    pub, private = rsa.newkeys(2048)
    signer = crypt.RSASigner.from_string(private.save_pkcs1(), key_id="fixture-key")
    now=int(time.time())
    token_claims={"iss":"https://accounts.google.com","aud":CLIENT_ID,
                  "iat":now-10,"exp":now+600,"sub":pilot["sub"]}
    signed=google_jwt.encode(signer,token_claims).decode()
    expired=google_jwt.encode(signer,{**token_claims,"iat":now-1200,"exp":now-600}).decode()
    pieces=signed.split(".")
    pieces[2]=("A" if pieces[2][0]!="A" else "B")+pieces[2][1:]
    tampered=".".join(pieces)
    certificate_response=MagicMock(status=200,
        data=json.dumps({"fixture-key":pub.save_pkcs1().decode()}).encode())
    token_response=MagicMock(status_code=200)
    with patch("app.google_oidc.BoundedGoogleRequest",return_value=MagicMock(return_value=certificate_response)), patch(
        "app.google_oidc.requests.post",return_value=token_response):
        token_response.json.return_value={"id_token":signed}
        assert exchange_code("code","verifier")["sub"]==pilot["sub"]
        for invalid in [expired,tampered]:
            token_response.json.return_value={"id_token":invalid}
            with pytest.raises(GoogleAuthenticationError):
                exchange_code("code","verifier")


def test_google_claims_cannot_elevate_local_role(pilot):
    _,params=start(pilot,school=pilot["other_school"])
    r,_=finish(pilot,params,email=pilot["other_email"],sub=pilot["sub"]+"-other",
               is_admin=True,roles=["platform_admin"],school_id=pilot["school"])
    assert r.status_code==303
    cookies=r.headers.get_list("set-cookie")
    assert any(SESSION in c and "Secure" in c and "HttpOnly" in c and "SameSite=lax" in c for c in cookies)
    assert pilot["client"].get("/me").json()["is_admin"] is False
    assert pilot["client"].get("/me").json()["school_id"] == pilot["other_school"]
    assert pilot["client"].get("/audit").status_code==403
