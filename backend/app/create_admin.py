import getpass

from sqlalchemy import select

from app.core.database import SessionLocal
from app.core.security import hash_password
from app.models import User


def main():
    print("LexVault — Create Administrator")

    username = input("Admin username: ").strip()
    email = input("Admin email: ").strip().lower()

    if not username or len(username) > 50:
        raise SystemExit("Username must contain 1–50 characters.")

    if "@" not in email or len(email) > 255:
        raise SystemExit("Enter a valid email address.")

    password = getpass.getpass("Admin password (hidden): ")
    confirmation = getpass.getpass("Confirm password (hidden): ")

    if password != confirmation:
        raise SystemExit("Passwords do not match.")

    try:
        password_hash = hash_password(password)
    except ValueError as exc:
        raise SystemExit(str(exc))

    with SessionLocal() as db:
        existing = db.scalar(
            select(User).where(
                (User.username == username) | (User.email == email)
            )
        )

        if existing:
            raise SystemExit("Username or email is already registered.")

        admin = User(
            username=username,
            email=email,
            password_hash=password_hash,
            role="admin",
            is_active=True,
        )
        db.add(admin)
        db.commit()

    print("Administrator created successfully.")


if __name__ == "__main__":
    main()
