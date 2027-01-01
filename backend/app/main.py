from fastapi import FastAPI, Depends, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from .config import settings
from .database import initialize_schema, get_db
from .models import User
from .schemas import UserCreate, UserOut, TokenOut
from .auth import hash_password, verify_password, create_access_token, get_current_user, require_admin, unauthorized
from .audit import record
from .alerts import offline_sweep
from .routers import schools, devices, alerts, ingest, goguardian, audit, google_sso
from .sso_security import password_allowed
from .connectors.google_chrome import sync_chromebooks_for_customer

app = FastAPI(title=settings.app_name)

# MVP only: existing databases need an explicit reviewed migration.
initialize_schema()

@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    # FastAPI's default validation response may echo input (including passwords).
    return JSONResponse(status_code=422, content={"detail": [
        {"loc": error["loc"], "msg": error["msg"], "type": error["type"]}
        for error in exc.errors()
    ]})


for router in (schools, devices, alerts, ingest, goguardian, audit, google_sso):
    app.include_router(router.router)


@app.get("/")
def root():
    return {"status": "ok", "service": "k-12-asset-guardian"}


@app.post("/auth/register", response_model=UserOut, status_code=201)
def register(payload: UserCreate, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    if payload.school_id != admin.school_id:
        raise HTTPException(status_code=403, detail="Forbidden")
    # Existing school admins can provision technicians, not more admins.
    if payload.is_admin:
        raise HTTPException(status_code=403, detail="Admin provisioning requires an operator")
    user = User(
        school_id=admin.school_id, email=str(payload.email).casefold(),
        hashed_password=hash_password(payload.password), is_admin=False,
    )
    try:
        db.add(user)
        db.flush()
        record(db, school_id=admin.school_id, actor_id=admin.id, action="user.created",
               resource_type="user", resource_id=user.id)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="User could not be created")
    db.refresh(user)
    return user


@app.post("/users/{user_id}/deactivate", response_model=UserOut)
def deactivate_user(user_id: int, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    target = db.query(User).filter(User.id == user_id, User.school_id == admin.school_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    if target.is_admin:
        raise HTTPException(status_code=403, detail="Admin lifecycle requires an operator")
    if target.is_active:
        target.is_active = False
        record(db, school_id=admin.school_id, actor_id=admin.id, action="user.deactivated",
               resource_type="user", resource_id=target.id)
        db.commit()
        db.refresh(target)
    return target


@app.post("/auth/login", response_model=TokenOut)
def login(response: Response, form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == form.username.strip().casefold()).first()
    if (not user or not user.is_active or not password_allowed(db, user.school_id)
            or not verify_password(form.password, user.hashed_password)):
        raise unauthorized()
    record(db, school_id=user.school_id, actor_id=user.id, action="auth.login",
           resource_type="user", resource_id=user.id)
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return TokenOut(access_token=create_access_token(user.id))


@app.post("/ops/offline-sweep")
def run_offline_sweep(db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    changed = offline_sweep(db, school_id=admin.school_id, actor_id=admin.id)
    return {"ok": True, "devices_marked_offline": changed}


@app.post("/connectors/google/chromebooks/sync")
def google_chromebook_sync(db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    # Until per-tenant credentials exist, a global service account may serve only
    # its explicitly configured school. Never accept a client-provided customer ID.
    if settings.google_school_id != admin.school_id or not settings.google_customer_id:
        raise HTTPException(status_code=403, detail="Google sync is not configured for this school")
    return sync_chromebooks_for_customer(db=db, school_id=admin.school_id,
                                        customer_id=settings.google_customer_id, actor_id=admin.id)


@app.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user
