from sqlalchemy import Column, Integer, String, ForeignKey, Text
from sqlalchemy.orm import relationship
from app.database import Base


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    rule_id = Column(String, nullable=False)
    severity = Column(String, nullable=False)   # CRITICAL | HIGH | MEDIUM | LOW
    title = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    file_name = Column(String, nullable=False)
    resource_name = Column(String, nullable=False)
    resource_type = Column(String, nullable=False)
    remediation = Column(Text, nullable=False)

    scan = relationship("Scan", back_populates="findings")
