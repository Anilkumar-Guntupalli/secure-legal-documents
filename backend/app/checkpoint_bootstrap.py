import argparse

from app.core.checkpoint_client import bootstrap_checkpoint
from app.core.database import SessionLocal


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Initialize an empty LexVault checkpoint from its verified ledger."
    )
    parser.add_argument(
        "--confirm-current-verified-ledger",
        action="store_true",
        help="confirm this is the reviewed database ledger to trust as the baseline",
    )
    args = parser.parse_args()
    if not args.confirm_current_verified_ledger:
        parser.error("explicit ledger confirmation is required")

    with SessionLocal() as db:
        bootstrap_checkpoint(db)
    print("Checkpoint initialized from the verified current ledger.")


if __name__ == "__main__":
    main()
