"""
Submission data models for AI Code Review & Security Analysis Agent.
"""
from __future__ import annotations
from enum import Enum
from typing import Optional, List, Dict, Any
from dataclasses import dataclass, field
from datetime import datetime, timezone
import uuid


class SubmissionMethod(str, Enum):
    """Method used to submit code for analysis."""
    DIRECT = "direct"
    PASTE = "direct"
    FILE = "file"
    DIRECT_INPUT = "direct_input"
    FILE_UPLOAD = "file_upload"
    CODE = "code"

    @classmethod
    def from_str(cls, val: str) -> SubmissionMethod:
        if isinstance(val, cls):
            return val
        if not isinstance(val, str):
            return cls.DIRECT
        normalized = val.strip().lower().replace(" ", "_").replace("-", "_")
        for name, member in cls.__members__.items():
            if name.lower() == normalized or member.value.lower() == normalized:
                return member
        return cls.DIRECT


@dataclass
class CodeSubmission:
    """Represents a submitted piece of code for analysis."""
    source_code: str
    language: str
    is_valid: bool = True
    validation_errors: List[str] = field(default_factory=list)
    submission_method: SubmissionMethod = SubmissionMethod.DIRECT
    filename: Optional[str] = None
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    file_size_bytes: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def code(self) -> str:
        """Alias for source_code."""
        return self.source_code

    @property
    def submission_id(self) -> str:
        """Alias for id."""
        return self.id

    @property
    def errors(self) -> List[str]:
        """Alias for validation_errors."""
        return self.validation_errors

    @property
    def error(self) -> Optional[str]:
        """First validation error if present."""
        return self.validation_errors[0] if self.validation_errors else None

    @property
    def error_message(self) -> Optional[str]:
        """Joined error message if errors present."""
        return "; ".join(self.validation_errors) if self.validation_errors else None

    def to_dict(self) -> Dict[str, Any]:
        """Convert submission into a serializable dictionary."""
        return {
            "id": self.id,
            "source_code": self.source_code,
            "language": self.language,
            "is_valid": self.is_valid,
            "validation_errors": self.validation_errors,
            "submission_method": self.submission_method.value if isinstance(self.submission_method, SubmissionMethod) else str(self.submission_method),
            "filename": self.filename,
            "created_at": self.created_at,
            "file_size_bytes": self.file_size_bytes,
            "metadata": self.metadata,
        }
