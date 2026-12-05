import pytest

from sqlalchemy import create_engine, func, inspect, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from engine.auth.passwords import verify_password
from engine.auth.service import AccountError, create_analyst
from engine.database.base import Base
from engine.database.models import AnalystSession, AnalystUser
from scripts.create_admin import provision_first_admin


@pytest.fixture
def test_engine():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(
        bind=engine,
        tables=[
            AnalystUser.__table__,
            AnalystSession.__table__,
        ],
    )

    yield engine
    engine.dispose()


def test_provision_first_admin_creates_secure_admin(test_engine):
    username = provision_first_admin(
        test_engine,
        "  PHYLON.Admin  ",
        "Strong-Admin-Password-123!",
    )

    assert username == "phylon.admin"

    with Session(test_engine) as session:
        user = session.scalar(
            select(AnalystUser).where(
                AnalystUser.username == "phylon.admin"
            )
        )

        assert user is not None
        assert user.role == "admin"
        assert user.enabled is True
        assert user.password_hash != "Strong-Admin-Password-123!"
        assert verify_password(
            "Strong-Admin-Password-123!",
            user.password_hash,
        )


def test_provisioning_refuses_second_admin(test_engine):
    provision_first_admin(
        test_engine,
        "first.admin",
        "Strong-Admin-Password-123!",
    )

    with pytest.raises(AccountError):
        provision_first_admin(
            test_engine,
            "second.admin",
            "Another-Strong-Password-123!",
        )

    with Session(test_engine) as session:
        admin_count = session.scalar(
            select(func.count())
            .select_from(AnalystUser)
            .where(AnalystUser.role == "admin")
        )

        assert admin_count == 1


def test_invalid_username_leaves_no_account(test_engine):
    with pytest.raises(ValueError):
        provision_first_admin(
            test_engine,
            "invalid username",
            "Strong-Admin-Password-123!",
        )

    with Session(test_engine) as session:
        assert session.scalar(
            select(func.count()).select_from(AnalystUser)
        ) == 0


def test_short_password_leaves_no_account(test_engine):
    with pytest.raises(ValueError):
        provision_first_admin(
            test_engine,
            "phylon.admin",
            "short",
        )

    with Session(test_engine) as session:
        assert session.scalar(
            select(func.count()).select_from(AnalystUser)
        ) == 0


def test_provisioning_creates_only_authentication_tables(test_engine):
    provision_first_admin(
        test_engine,
        "phylon.admin",
        "Strong-Admin-Password-123!",
    )

    tables = set(inspect(test_engine).get_table_names())

    assert tables == {"analyst_users", "analyst_sessions"}


def test_existing_non_admin_account_does_not_block_first_admin(test_engine):
    with Session(test_engine) as session:
        create_analyst(
            session,
            "existing.analyst",
            "Strong-Analyst-Password-123!",
        )
        session.commit()

    username = provision_first_admin(
        test_engine,
        "phylon.admin",
        "Strong-Admin-Password-123!",
    )

    assert username == "phylon.admin"

    with Session(test_engine) as session:
        admin_count = session.scalar(
            select(func.count())
            .select_from(AnalystUser)
            .where(AnalystUser.role == "admin")
        )

        assert admin_count == 1


def test_concurrent_provisioning_creates_only_one_admin(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    database_path = tmp_path / "concurrent-provisioning.db"

    concurrent_engine = create_engine(
        f"sqlite:///{database_path}",
        connect_args={
            "check_same_thread": False,
            "timeout": 10,
        },
    )

    barrier = Barrier(2)

    def provision(username):
        barrier.wait()

        try:
            return provision_first_admin(
                concurrent_engine,
                username,
                "Strong-Admin-Password-123!",
            )
        except AccountError:
            return None

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [
                executor.submit(provision, "first.admin"),
                executor.submit(provision, "second.admin"),
            ]

            results = [future.result(timeout=20) for future in futures]

        assert sum(result is not None for result in results) == 1

        with Session(concurrent_engine) as session:
            admin_count = session.scalar(
                select(func.count())
                .select_from(AnalystUser)
                .where(AnalystUser.role == "admin")
            )

            assert admin_count == 1
    finally:
        concurrent_engine.dispose()


def test_concurrent_provisioning_creates_only_one_admin(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    database_path = tmp_path / "concurrent-provisioning.db"

    concurrent_engine = create_engine(
        f"sqlite:///{database_path}",
        connect_args={
            "check_same_thread": False,
            "timeout": 10,
        },
    )

    barrier = Barrier(2)

    def provision(username):
        barrier.wait()

        try:
            return provision_first_admin(
                concurrent_engine,
                username,
                "Strong-Admin-Password-123!",
            )
        except AccountError:
            return None

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [
                executor.submit(provision, "first.admin"),
                executor.submit(provision, "second.admin"),
            ]

            results = [future.result(timeout=20) for future in futures]

        assert sum(result is not None for result in results) == 1

        with Session(concurrent_engine) as session:
            admin_count = session.scalar(
                select(func.count())
                .select_from(AnalystUser)
                .where(AnalystUser.role == "admin")
            )

            assert admin_count == 1
    finally:
        concurrent_engine.dispose()
