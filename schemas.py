from pydantic import BaseModel
from typing import Optional

# Dette er din RBAC-model i Python-format
class UserSchema(BaseModel):
    username: str
    hashed_password: str
    role: str  # "admin", "user", eller "guest"
    is_active: bool = True # Krav: Account status model

    class Config:
        from_attributes = True