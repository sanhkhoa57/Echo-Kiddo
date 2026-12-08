"""User Pydantic Schemas."""
from enum import Enum
from pydantic import BaseModel, ConfigDict, EmailStr, Field


class UserRole(str, Enum):
    PARENT = "parent"
    ADMIN = "admin"


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=10, description="Minimum 10 characters for parent password")
    role: UserRole = UserRole.PARENT


class UserLogin(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Plain lookup key, like the web login form: no format check here, so lab accounts
    # on reserved domains (the demo parent@ogk.local) can still sign in through the API.
    email: str = Field(min_length=3, max_length=254)
    password: str


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    role: str
    created_at_utc: str
