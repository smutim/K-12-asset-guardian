"""Trusted operator-only CLI. Run on the backend host, never expose as an API."""
import argparse
from getpass import getpass
from pydantic import TypeAdapter, EmailStr
from sqlalchemy.exc import IntegrityError
from .auth import hash_password
from .api_keys import generate_key, digest_key
from .audit import record
from .database import initialize_schema, SessionLocal
from .models import School, User, SchoolApiKey


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    school = sub.add_parser("school")
    school.add_argument("--name", required=True)
    school.add_argument("--email", required=True)
    admin = sub.add_parser("admin")
    admin.add_argument("--school-id", required=True, type=int)
    admin.add_argument("--email", required=True)
    issue = sub.add_parser("issue-key")
    issue.add_argument("--school-id", required=True, type=int)
    issue.add_argument("--label", required=True)
    revoke = sub.add_parser("revoke-key")
    revoke.add_argument("--school-id", required=True, type=int)
    revoke.add_argument("--key-id", required=True, type=int)
    args = parser.parse_args()
    initialize_schema()
    try:
        with SessionLocal.begin() as db:
            if args.command in {"school", "admin"}:
                email = str(TypeAdapter(EmailStr).validate_python(args.email)).casefold()
                password = getpass("Administrator password: ")
                if password != getpass("Confirm password: "):
                    raise ValueError("Passwords differ")
                password_hash = hash_password(password)
                if args.command == "school":
                    tenant = School(name=args.name.strip())
                    db.add(tenant)
                    db.flush()
                else:
                    tenant = db.get(School, args.school_id)
                    if not tenant:
                        raise ValueError("Unknown school")
                user = User(school_id=tenant.id, email=email, hashed_password=password_hash, is_admin=True)
                db.add(user)
                db.flush()
                record(db, school_id=tenant.id, actor_id=None, action="operator.admin_provisioned",
                       resource_type="user", resource_id=user.id)
                result = f"School ID {tenant.id}; administrator ID {user.id}"
            else:
                tenant = db.get(School, args.school_id)
                if not tenant:
                    raise ValueError("Unknown school")
                if args.command == "issue-key":
                    raw = generate_key()
                    key = SchoolApiKey(school_id=tenant.id, label=args.label, key=digest_key(raw))
                    db.add(key)
                    db.flush()
                    record(db, school_id=tenant.id, actor_id=None, action="operator.key_issued",
                           resource_type="api_key", resource_id=key.id)
                    result = f"Key ID {key.id}. Copy once into a secret store: {raw}"
                else:
                    key = db.query(SchoolApiKey).filter(
                        SchoolApiKey.school_id == tenant.id, SchoolApiKey.id == args.key_id
                    ).first()
                    if not key:
                        raise ValueError("Unknown key")
                    key.is_active = False
                    record(db, school_id=tenant.id, actor_id=None, action="operator.key_revoked",
                           resource_type="api_key", resource_id=key.id)
                    result = "Key revoked"
        print(result)
    except (IntegrityError, ValueError):
        raise SystemExit("Provisioning failed: check input, password requirements and duplicates.") from None


if __name__ == "__main__":
    main()
