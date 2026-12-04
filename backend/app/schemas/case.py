from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


CaseStatus = Literal["OPEN", "UNDER_INVESTIGATION", "CLOSED", "ARCHIVED"]
CasePriority = Literal["LOW", "NORMAL", "HIGH", "URGENT"]
CaseClassification = Literal["OFFICIAL", "CONFIDENTIAL", "SECRET", "TOP_SECRET"]


class CaseCreate(BaseModel):
    case_number: str = Field(min_length=3, max_length=50)
    title: str = Field(min_length=3, max_length=200)
    description: str | None = None
    status: CaseStatus = "OPEN"
    category: str = Field(default="GENERAL_INVESTIGATION", min_length=2, max_length=80)
    department: str | None = Field(default=None, max_length=120)
    priority: CasePriority = "NORMAL"
    classification: CaseClassification = "OFFICIAL"
    incident_date: str | None = Field(default=None, max_length=40)
    incident_location: str | None = Field(default=None, max_length=200)
    assigned_officer_id: int | None = None


class CaseUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None
    status: CaseStatus | None = None
    category: str | None = Field(default=None, min_length=2, max_length=80)
    department: str | None = Field(default=None, max_length=120)
    priority: CasePriority | None = None
    classification: CaseClassification | None = None
    incident_date: str | None = Field(default=None, max_length=40)
    incident_location: str | None = Field(default=None, max_length=200)
    assigned_officer_id: int | None = None


class CaseResponse(BaseModel):
    id: int
    case_number: str
    title: str
    description: str | None
    status: str
    category: str = "GENERAL_INVESTIGATION"
    department: str | None = None
    priority: str = "NORMAL"
    classification: str = "OFFICIAL"
    incident_date: str | None = None
    incident_location: str | None = None
    assigned_officer_id: int | None = None
    assigned_officer_name: str | None = None
    assigned_officer_role: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)

