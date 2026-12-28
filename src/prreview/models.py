from typing import Literal

from pydantic import BaseModel, Field, field_validator

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class Finding(BaseModel):
    file: str
    line: int = Field(ge=1)
    severity: Severity = "medium"
    category: str = Field(default="bug", max_length=60)
    message: str = Field(min_length=3, max_length=1200)
    evidence: str = Field(default="", max_length=500)

    @field_validator("severity", mode="before")
    @classmethod
    def _norm_severity(cls, v):
        v = str(v).strip().lower()
        return {"info": "low", "minor": "low", "major": "high", "warning": "medium", "error": "high"}.get(v, v)

    @field_validator("category", mode="before")
    @classmethod
    def _norm_category(cls, v):
        return str(v).strip().lower()[:60] or "bug"


class RawFinding(BaseModel):
    """What the model is asked to return for one file (the file name is added by us)."""
    line: int
    severity: str = "medium"
    category: str = "bug"
    message: str
    evidence: str = ""


class RawFindingList(BaseModel):
    findings: list[RawFinding] = Field(default_factory=list)
