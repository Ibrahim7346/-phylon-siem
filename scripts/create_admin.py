#!/usr/bin/env python3
"""Provision the first PHYLON SENTINEL administrator account."""

import argparse
import getpass
import sys
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.auth.service import AccountError, create_analyst
from engine.database.base import Base
from engine.database.config import DATABASE_PATH, engine
from engine.database.models import AnalystSession, AnalystUser


def create_auth_tables(bind) -> None:
    """Create only the authentication tables, without running migrations."""
    Base.metadata.create_all(
        bind=bind,
        tables=[
            AnalystUser.__table__,
            AnalystSession.__table__,
        ],
    )


def provision_first_admin(bind, username: str, password: str) -> str:
    """Create the first administrator under an exclusive SQLite write lock."""
    with bind.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        create_auth_tables(connection)

        with Session(
            bind=connection,
            autoflush=False,
            expire_on_commit=False,
            join_transaction_mode="control_fully",
        ) as session:
            try:
                existing_admin = session.scalar(
                    select(AnalystUser.user_id)
                    .where(AnalystUser.role == "admin")
                    .limit(1)
                )

                if existing_admin is not None:
                    raise AccountError(
                        "An administrator account already exists. "
                        "Initial provisioning is disabled."
                    )

                user = create_analyst(
                    session,
                    username,
                    password,
                    role="admin",
                )

                session.commit()
                return user.username

            except Exception:
                session.rollback()
                raise


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Provision the first PHYLON SENTINEL administrator."
    )
    parser.parse_args(argv)

    if not DATABASE_PATH.is_file():
        print(
            f"ERROR: PHYLON database not found: {DATABASE_PATH}",
            file=sys.stderr,
        )
        return 1

    print("PHYLON SENTINEL — Initial Administrator Provisioning")
    print("=" * 55)

    username = input("Administrator username: ")
    password = getpass.getpass("Administrator password: ")
    confirmation = getpass.getpass("Confirm password: ")

    if password != confirmation:
        print("ERROR: Passwords do not match.", file=sys.stderr)
        return 1

    try:
        created_username = provision_first_admin(
            engine,
            username,
            password,
        )
    except (ValueError, AccountError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except SQLAlchemyError:
        print(
            "ERROR: Database operation failed. "
            "No administrator was provisioned.",
            file=sys.stderr,
        )
        return 1

    print()
    print(f"SUCCESS: Administrator '{created_username}' created.")
    print("Keep the password secure. It cannot be retrieved from the database.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
