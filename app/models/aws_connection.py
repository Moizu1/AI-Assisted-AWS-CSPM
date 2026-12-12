import secrets

from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    ForeignKey,
    Text,
    CheckConstraint
)

from app.database.database import Base


class AWSConnection(Base):
    __tablename__ = "aws_connections"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False,
        index=True
    )

    account_name = Column(
        String(150),
        nullable=False
    )

    aws_account_id = Column(
        String(12),
        nullable=False
    )

    role_arn = Column(
        String(255),
        nullable=False
    )

    external_id = Column(
        String(64),
        unique=True,
        nullable=False,
        default=lambda: secrets.token_urlsafe(32)
    )

    region = Column(
        String(50),
        nullable=False,
        default="us-east-1"
    )

    status = Column(
        String(30),
        nullable=False,
        default="PENDING"
    )

    last_verified_at = Column(
        DateTime(timezone=True),
        nullable=True
    )

    last_error = Column(
        Text,
        nullable=True
    )

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING', 'CONNECTED', 'FAILED', 'DISABLED')",
            name="check_aws_connection_status"
        ),
    )