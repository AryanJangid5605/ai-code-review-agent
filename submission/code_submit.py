"""
Code Submitter Module for AI Code Review & Security Analysis Agent.

Handles submission of raw code snippets and file uploads, performs language detection,
sanitization, size validation, and syntax checking.
"""
from __future__ import annotations
import sys
import os
from typing import Optional, List

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from models.submission import CodeSubmission, SubmissionMethod
from submission.language_detector import LanguageDetector
from submission.syntax_validator import SyntaxValidator


class CodeSubmitter:
    """
    Coordinates code submission, sanitization, language detection,
    and syntax validation for review requests.
    """

    def __init__(
        self,
        max_file_size_mb: float = 5,
        supported_extensions: Optional[List[str]] = None,
    ) -> None:
        """
        Initialize CodeSubmitter with size limit and supported extensions.
        
        Args:
            max_file_size_mb (float): Maximum file upload size in megabytes. Defaults to 5.
            supported_extensions (Optional[List[str]]): List of valid file extensions.
                Defaults to [".py", ".java"].
        """
        self.max_file_size_mb = max_file_size_mb
        self.max_file_size_bytes = int(max_file_size_mb * 1024 * 1024)

        if supported_extensions is None:
            self.supported_extensions = [".py", ".java"]
        else:
            self.supported_extensions = [
                ext.lower() if ext.startswith(".") else f".{ext.lower()}"
                for ext in supported_extensions
            ]

        self.language_detector = LanguageDetector()
        self.syntax_validator = SyntaxValidator()

    def _sanitize_code(self, source_code: str) -> str:
        """
        Sanitize source code by removing null bytes and normalizing line endings.
        
        Args:
            source_code (str): Raw input source code.
            
        Returns:
            str: Sanitized source code with normalized LF line endings.
        """
        if not source_code:
            return ""

        # Strip null bytes
        sanitized = source_code.replace("\x00", "")

        # Normalize line endings: CRLF -> LF, CR -> LF
        sanitized = sanitized.replace("\r\n", "\n").replace("\r", "\n")

        return sanitized

    def submit_code(
        self,
        source_code: str = "",
        language: Optional[str] = None,
        filename: Optional[str] = None,
        **kwargs,
    ) -> CodeSubmission:
        """
        Submit raw source code string for analysis.
        
        Args:
            source_code (str): Source code string to submit.
            language (Optional[str]): Language ('python' or 'java'). If omitted or 'Auto-detect',
                the language will be auto-detected from content.
            filename (Optional[str]): Optional filename associated with snippet.
            **kwargs: Allows compatibility with callers passing `code=...`.
            
        Returns:
            CodeSubmission: Populated CodeSubmission model with syntax validation results.
        """
        if not source_code and "code" in kwargs:
            source_code = str(kwargs["code"])

        sanitized_code = self._sanitize_code(source_code)

        # Detect language if not specified or set to auto
        if not language or language.strip().lower() in ("auto-detect", "auto", "none"):
            detected_language = self.language_detector.detect(
                sanitized_code, filename=filename
            )
        else:
            detected_language = language.strip().lower()

        # Validate syntax
        is_valid, validation_errors = self.syntax_validator.validate(
            sanitized_code, detected_language
        )

        # Determine submission method enum
        method = SubmissionMethod.PASTE

        size_bytes = len(sanitized_code.encode("utf-8"))

        try:
            return CodeSubmission(
                source_code=sanitized_code,
                language=detected_language,
                is_valid=is_valid,
                validation_errors=validation_errors,
                submission_method=method,
                filename=filename,
                file_size_bytes=size_bytes,
            )
        except TypeError:
            return CodeSubmission(
                source_code=sanitized_code,
                language=detected_language,
                is_valid=is_valid,
                validation_errors=validation_errors,
                submission_method=method,
                filename=filename,
            )

    def submit_file(
        self,
        file_content: bytes,
        filename: str,
    ) -> CodeSubmission:
        """
        Submit a source code file for analysis.
        
        Args:
            file_content (bytes): Raw file bytes.
            filename (str): Name of the file including extension.
            
        Returns:
            CodeSubmission: Populated CodeSubmission model with syntax validation results.
            
        Raises:
            ValueError: If filename is empty, extension is unsupported,
                file size exceeds maximum limit, or decoding fails.
        """
        if not filename or not isinstance(filename, str):
            raise ValueError("Filename must be provided as a non-empty string.")

        _, ext = os.path.splitext(filename.strip().lower())
        if not ext or ext not in self.supported_extensions:
            raise ValueError(
                f"Unsupported file extension '{ext}'. Supported extensions are: {self.supported_extensions}"
            )

        file_size = len(file_content)
        if file_size > self.max_file_size_bytes:
            raise ValueError(
                f"File size ({file_size} bytes) exceeds maximum allowed size of "
                f"{self.max_file_size_mb} MB ({self.max_file_size_bytes} bytes)."
            )

        try:
            source_code = file_content.decode("utf-8")
        except UnicodeDecodeError as e:
            raise ValueError(f"Failed to decode file content as UTF-8: {e}")

        sanitized_code = self._sanitize_code(source_code)

        detected_language = self.language_detector.detect(
            sanitized_code, filename=filename
        )

        is_valid, validation_errors = self.syntax_validator.validate(
            sanitized_code, detected_language
        )

        method = SubmissionMethod.FILE_UPLOAD

        try:
            return CodeSubmission(
                source_code=sanitized_code,
                language=detected_language,
                is_valid=is_valid,
                validation_errors=validation_errors,
                submission_method=method,
                filename=filename,
                file_size_bytes=file_size,
            )
        except TypeError:
            return CodeSubmission(
                source_code=sanitized_code,
                language=detected_language,
                is_valid=is_valid,
                validation_errors=validation_errors,
                submission_method=method,
                filename=filename,
            )

    def submit(self, *args, **kwargs) -> CodeSubmission:
        """
        Generic submission dispatcher compatible with UI and script helpers.
        """
        if args and isinstance(args[0], bytes):
            return self.submit_file(*args, **kwargs)
        if "file_content" in kwargs:
            return self.submit_file(**kwargs)
        return self.submit_code(*args, **kwargs)

    def __call__(self, *args, **kwargs) -> CodeSubmission:
        """Allow calling the instance directly."""
        return self.submit(*args, **kwargs)
