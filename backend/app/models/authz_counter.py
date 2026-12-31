from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, DateTime, String, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AuthzCounter(Base):
    __tablename__ = "authz_counters"

    bucket: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    role: Mapped[str] = mapped_column(String(16), primary_key=True)
    route: Mapped[str] = mapped_column(String(160), primary_key=True)
    allowed: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"), default=0)
    denied: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"), default=0)
