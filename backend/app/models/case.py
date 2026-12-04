from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.user import User


class Case(Base):
    __tablename__ = "cases"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )
    case_number: Mapped[str] = mapped_column(
        String(50), unique=True, nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="OPEN"
    )
    category: Mapped[str] = mapped_column(
        String(80), nullable=False, default="GENERAL_INVESTIGATION"
    )
    department: Mapped[str | None] = mapped_column(String(120), nullable=True)
    priority: Mapped[str] = mapped_column(
        String(20), nullable=False, default="NORMAL"
    )
    classification: Mapped[str] = mapped_column(
        String(30), nullable=False, default="OFFICIAL"
    )
    incident_date: Mapped[str | None] = mapped_column(String(40), nullable=True)
    incident_location: Mapped[str | None] = mapped_column(String(200), nullable=True)
    assigned_officer_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=True,
    )

    assigned_officer: Mapped["User | None"] = relationship(
        "User", foreign_keys=[assigned_officer_id], lazy="joined"
    )
