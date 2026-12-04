from typing import Literal

from pydantic import BaseModel, Field


AssetStatus = Literal[
    "RECEIVED",
    "SECURED",
    "IN_CUSTODY",
    "TRANSFERRED",
    "RELEASED",
    "RETURNED",
    "DISPOSED",
]


class AssetCreate(BaseModel):
    asset_tag: str = Field(min_length=1, max_length=80)
    case_id: int = Field(ge=1)
    name: str = Field(min_length=1, max_length=150)
    category: str = Field(min_length=1, max_length=80)
    description: str = Field(min_length=1)
    current_holder: str | None = Field(default=None, max_length=100)
    storage_location: str | None = Field(default=None, max_length=255)


class AssetLifecycleUpdate(BaseModel):
    status: AssetStatus
    holder: str | None = Field(default=None, max_length=100)
    location: str | None = Field(default=None, max_length=255)
    notes: str | None = Field(default=None, max_length=2000)
