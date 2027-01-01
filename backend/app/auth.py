from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import jwt, JWTError
from sqlalchemy.orm import Session

from .config import settings
from .database import get_db
from .models import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def hash_password(password: str) -> str:
    encoded = password.encode("utf-8")
    if len(password) < 12 or len(encoded) > 72:
        raise ValueError("Password must be at least 12 characters and at most 72 UTF-8 bytes")
    return bcrypt.hashpw(encoded, bcrypt.gensalt()).decode("ascii")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("ascii"))
    except (ValueError, TypeError, UnicodeError):
        return False


def create_access_token(user_id: int) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {"sub": str(user_id), "iat": now, "exp": now + timedelta(minutes=settings.jwt_exp_minutes),
         "iss": settings.jwt_issuer, "aud": settings.jwt_audience},
        settings.jwt_secret.get_secret_value(), algorithm=settings.jwt_algorithm,
    )


def decode_access_token(token: str) -> Optional[int]:
    try:
        payload = jwt.decode(
            token, settings.jwt_secret.get_secret_value(),
            algorithms=[settings.jwt_algorithm], issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            options={"require_exp": True, "require_iat": True, "require_sub": True,
                     "require_iss": True, "require_aud": True},
        )
        user_id = int(payload["sub"])
        return user_id if user_id > 0 else None
    except (JWTError, KeyError, ValueError, TypeError, OverflowError):
        return None


def unauthorized() -> HTTPException:
    return HTTPException(status_code=401, detail="Invalid credentials or access token",
                         headers={"WWW-Authenticate": "Bearer"})


def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> User:
    user_id = decode_access_token(token)
    user = db.get(User, user_id) if user_id else None
    if not user or not user.is_active:
        raise unauthorized()
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required")
    return user
