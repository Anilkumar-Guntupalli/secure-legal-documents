from datetime import datetime
from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class ForensicAcquisition(Base):
    __tablename__ = "forensic_acquisitions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    acquisition_reference: Mapped[str] = mapped_column(String(60), unique=True, index=True, nullable=False)
    case_id: Mapped[int] = mapped_column(
        ForeignKey("cases.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("police_assets.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    source_device_model: Mapped[str] = mapped_column(String(150), nullable=False)
    source_device_serial: Mapped[str] = mapped_column(String(100), nullable=False)
    source_capacity_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sector_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=512)
    write_blocker_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    write_blocker_model: Mapped[str] = mapped_column(String(120), nullable=False)
    format: Mapped[str] = mapped_column(String(30), nullable=False, default="RAW_DD")
    image_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    image_file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    image_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    md5_hash: Mapped[str] = mapped_column(String(32), nullable=False)
    sha1_hash: Mapped[str] = mapped_column(String(40), nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(40), nullable=False, default="VERIFIED_IDENTICAL")
    acquisition_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    acquired_by: Mapped[str] = mapped_column(String(100), nullable=False)
    acquired_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
