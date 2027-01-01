"""Google OpenID Connect authorization-code exchange. Fixed trusted endpoints."""
import base64
import hashlib
import hmac
from urllib.parse import urlencode

import requests
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2 import id_token

from .config import settings

AUTHORIZATION_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"


class GoogleAuthenticationError(Exception):
    """Generic failure; upstream token/error content must not be exposed."""


def authorization_url(*, state: str, nonce: str, verifier: str, hosted_domain: str) -> str:
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return AUTHORIZATION_URL + "?" + urlencode({
        "client_id": settings.google_oauth_client_id,
        "redirect_uri": settings.google_oauth_redirect_uri,
        "response_type": "code",
        "scope": "openid email",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "hd": hosted_domain,
        "prompt": "select_account",
        "access_type": "online",
    })


class BoundedGoogleRequest(GoogleRequest):
    def __call__(self, *args, **kwargs):
        kwargs["timeout"] = 10
        return super().__call__(*args, **kwargs)


def exchange_code(code: str, verifier: str) -> dict:
    # Token + JWKS retrieval is server-to-server. Never follow token endpoint redirects.
    try:
        response = requests.post(TOKEN_URL, data={
            "code": code,
            "client_id": settings.google_oauth_client_id,
            "client_secret": settings.google_oauth_client_secret.get_secret_value(),
            "redirect_uri": settings.google_oauth_redirect_uri,
            "grant_type": "authorization_code",
            "code_verifier": verifier,
        }, timeout=10, allow_redirects=False)
        if response.status_code != 200:
            raise GoogleAuthenticationError()
        encoded = response.json().get("id_token")
        if not isinstance(encoded, str) or not encoded:
            raise GoogleAuthenticationError()
        # Google library verifies signature/key, expiry, audience and issuer.
        with requests.Session() as session:
            claims = id_token.verify_oauth2_token(
                encoded, BoundedGoogleRequest(session=session), settings.google_oauth_client_id)
        # Do not return or persist OAuth access/refresh or ID tokens.
        return claims
    except Exception:
        # Keep even malformed/provider transport responses and secrets out of logs.
        raise GoogleAuthenticationError() from None


def verified_identity(claims: dict, nonce: str, hosted_domain: str) -> tuple[str, str]:
    """Additional application-bound claim checks after cryptographic verification."""
    try:
        actual_nonce, email, sub = claims.get("nonce"), claims.get("email"), claims.get("sub")
        hd = claims.get("hd")
        if (claims.get("iss") not in {"https://accounts.google.com", "accounts.google.com"}
                or claims.get("aud") != settings.google_oauth_client_id
                or ("azp" in claims and claims["azp"] != settings.google_oauth_client_id)
                or not isinstance(actual_nonce, str)
                or not hmac.compare_digest(actual_nonce.encode(), nonce.encode())
                or claims.get("email_verified") is not True
                or not isinstance(hd, str) or hd.casefold() != hosted_domain
                or not isinstance(email, str) or len(email) > 255 or "@" not in email
                or not isinstance(sub, str) or not sub or len(sub) > 255):
            raise GoogleAuthenticationError()
        return email.casefold(), sub
    except (AttributeError, TypeError, UnicodeError):
        raise GoogleAuthenticationError() from None
