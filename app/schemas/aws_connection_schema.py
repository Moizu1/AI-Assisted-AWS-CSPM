from datetime import datetime
from pydantic import BaseModel, ConfigDict


class AWSConnectionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int
    account_name: str
    aws_account_id: str
    role_arn: str
    region: str
    status: str
    last_verified_at: datetime | None = None
    last_error: str | None = None
    created_at: datetime