import argparse

from app.core.checkpoint_client import checkpoint_committed_ledger
from app.core.database import SessionLocal


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Append a verified committed ledger tail to its checkpoint."
    )
    parser.add_argument(
        "--confirm-append-verified-tail",
        action="store_true",
        help="confirm only a verified extension of the existing checkpoint is intended",
    )
    args = parser.parse_args()
    if not args.confirm_append_verified_tail:
        parser.error("explicit verified-tail confirmation is required")

    with SessionLocal() as db:
        checkpoint_committed_ledger(db)
    print("Verified database ledger matches or extends the checkpoint.")


if __name__ == "__main__":
    main()
