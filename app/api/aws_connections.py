from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.dependencies import get_db
from app.core.dependencies import get_current_user
from app.models.user import User
from app.models.aws_connection import AWSConnection
from app.schemas.aws_connection_schema import AWSConnectionResponse

from app.services.aws_connection_service import (
    create_aws_connection,
    get_user_connections,
    disable_aws_connection,
    verify_aws_connection
)

router = APIRouter()


@router.post("/")
def add_aws_connection(
    account_name: str,
    aws_account_id: str,
    role_arn: str,
    region: str = "us-east-1",
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    try:
        connection = create_aws_connection(
            db=db,
            user_id=current_user.id,
            account_name=account_name,
            aws_account_id=aws_account_id,
            role_arn=role_arn,
            region=region
        )

        return {
            "message": "AWS connection created. Verification is pending.",
            "connection_id": connection.id,
            "account_name": connection.account_name,
            "aws_account_id": connection.aws_account_id,
            "role_arn": connection.role_arn,
            "external_id": connection.external_id,
            "status": connection.status
        }

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/", response_model=list[AWSConnectionResponse])
def list_aws_connections(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    connections = get_user_connections(
        db=db,
        user_id=current_user.id
    )

    return connections


@router.get("/{connection_id}", response_model=AWSConnectionResponse)
def get_aws_connection(
    connection_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    connection = (
        db.query(AWSConnection)
        .filter(
            AWSConnection.id == connection_id,
            AWSConnection.user_id == current_user.id
        )
        .first()
    )

    if not connection:
        raise HTTPException(
            status_code=404,
            detail="AWS connection not found"
        )

    return connection


@router.post("/{connection_id}/verify")
def verify_connection(
    connection_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    try:
        result = verify_aws_connection(
            db=db,
            connection_id=connection_id,
            user_id=current_user.id
        )

        if not result:
            raise HTTPException(
                status_code=404,
                detail="AWS connection not found"
            )

        return {
            "message": "AWS connection verified successfully",
            "connection_id": connection_id,
            **result
        }

    except ValueError as e:
        raise HTTPException(
            status_code=400,
            detail=str(e)
        )

@router.patch("/{connection_id}/disable")
def disable_connection(
    connection_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    connection = disable_aws_connection(
        db=db,
        connection_id=connection_id,
        user_id=current_user.id
    )

    if not connection:
        raise HTTPException(
            status_code=404,
            detail="AWS connection not found"
        )

    return {
        "message": "AWS connection disabled successfully",
        "connection_id": connection.id,
        "status": connection.status
    }