import os
import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.database import Base


TEST_DATABASE_URL = (
    "postgresql+pg8000://postgres:14May2002@localhost:5432/aws_cspm_test"
)


@pytest.fixture(scope="session")
def test_engine():
    engine = create_engine(TEST_DATABASE_URL)

    Base.metadata.create_all(bind=engine)

    yield engine

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def db(test_engine):
    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine,
    )

    session = TestingSessionLocal()

    try:
        yield session
    finally:
        session.rollback()
        session.close()