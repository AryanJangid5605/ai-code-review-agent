"""
Language Detector Module for AI Code Review & Security Analysis Agent.

Provides heuristics and extension-based language detection for Python and Java code.
"""
from __future__ import annotations
import os
import re
from typing import Optional, Dict, Pattern


class LanguageDetector:
    """
    Detects whether source code is Python or Java based on filename extension
    or structural code heuristics and confidence scoring.
    """

    PYTHON = "python"
    JAVA = "java"

    # Python pattern heuristics
    PYTHON_PATTERNS: Dict[str, Pattern[str]] = {
        "def_or_class_colon": re.compile(
            r"^\s*(?:async\s+def|def|class)\s+[a-zA-Z_]\w*.*?:\s*(?:#.*)?$",
            re.MULTILINE,
        ),
        "import_statement": re.compile(
            r"^\s*(?:from\s+[\w\.]+\s+import|import\s+[\w\.]+)",
            re.MULTILINE,
        ),
        "indentation_pattern": re.compile(
            r"^\s{4,}[a-zA-Z_]\w*|^\t+[a-zA-Z_]\w*",
            re.MULTILINE,
        ),
        "print_function": re.compile(
            r"\bprint\s*\(.*?\)",
            re.MULTILINE,
        ),
        "f_string": re.compile(
            r'\bf["\'].*?\{.*?\}["\']',
            re.MULTILINE,
        ),
        "decorator": re.compile(
            r"^\s*@[a-zA-Z_]\w*",
            re.MULTILINE,
        ),
        "keywords_constructs": re.compile(
            r"\b(elif|lambda|pass|None|True|False|self|__init__|__name__)\b",
            re.MULTILINE,
        ),
    }

    # Java pattern heuristics
    JAVA_PATTERNS: Dict[str, Pattern[str]] = {
        "public_class": re.compile(
            r"\b(?:public\s+)?(?:abstract\s+|final\s+)?class\s+[A-Za-z_]\w*",
            re.MULTILINE,
        ),
        "private_protected": re.compile(
            r"\b(?:public|protected|private)\s+(?:static\s+)?(?:final\s+)?(?:synchronized\s+)?[\w<>\[\]]+\s+[a-zA-Z_]\w*\s*\(",
            re.MULTILINE,
        ),
        "system_out": re.compile(
            r"\bSystem\.(?:out|err)\.(?:println|print|printf)\b",
            re.MULTILINE,
        ),
        "void_main": re.compile(
            r"\b(?:public\s+static\s+)?void\s+main\s*\(\s*String\s*(?:\[\s*\]\s*\w+|\w+\s*\[\s*\]|\.\.\.\s*\w+)\s*\)",
            re.MULTILINE,
        ),
        "semicolons_end": re.compile(
            r";\s*(?://.*)?$",
            re.MULTILINE,
        ),
        "import_with_dots": re.compile(
            r"^\s*(?:package|import)\s+[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)+\s*;",
            re.MULTILINE,
        ),
        "curly_braces_patterns": re.compile(
            r"(?:\{|\})\s*(?://.*)?$",
            re.MULTILINE,
        ),
        "keywords_constructs": re.compile(
            r"\b(?:boolean|byte|char|double|float|int|long|short|void|new|instanceof|interface|extends|implements|throws|@Override)\b",
            re.MULTILINE,
        ),
    }

    def detect(self, source_code: str, filename: Optional[str] = None) -> str:
        """
        Detect language of source code.
        
        Args:
            source_code (str): Source code content.
            filename (Optional[str]): Optional filename with extension.
            
        Returns:
            str: "python" or "java"
        """
        if filename:
            detected = self._detect_from_filename(filename)
            if detected:
                return detected

        return self._detect_from_content(source_code)

    def _detect_from_filename(self, filename: Optional[str]) -> Optional[str]:
        """
        Detect language based on filename extension.
        
        Args:
            filename (Optional[str]): Filename to check.
            
        Returns:
            Optional[str]: "python", "java", or None if unrecognized.
        """
        if not filename or not isinstance(filename, str):
            return None

        _, ext = os.path.splitext(filename.strip().lower())
        if ext == ".py":
            return self.PYTHON
        elif ext == ".java":
            return self.JAVA
        return None

    def _detect_from_content(self, source_code: str) -> str:
        """
        Detect language from code heuristics and confidence scores.
        
        Args:
            source_code (str): Code content to analyze.
            
        Returns:
            str: Language with highest confidence score ("python" or "java").
        """
        if not source_code or not source_code.strip():
            return self.PYTHON

        py_score = self._get_confidence_score(source_code, self.PYTHON)
        java_score = self._get_confidence_score(source_code, self.JAVA)

        if java_score > py_score:
            return self.JAVA
        return self.PYTHON

    def _get_confidence_score(self, source_code: str, language: str) -> float:
        """
        Calculate confidence score (0.0 to 1.0) that source_code matches language.
        
        Args:
            source_code (str): Source code text.
            language (str): Target language to score ("python" or "java").
            
        Returns:
            float: Confidence score between 0.0 and 1.0.
        """
        if not source_code or not source_code.strip():
            return 0.0

        lang = language.strip().lower()
        if lang == self.PYTHON:
            patterns = self.PYTHON_PATTERNS
        elif lang == self.JAVA:
            patterns = self.JAVA_PATTERNS
        else:
            return 0.0

        total_patterns = len(patterns)
        if total_patterns == 0:
            return 0.0

        matched_count = 0
        hit_counts = 0

        for pattern in patterns.values():
            matches = pattern.findall(source_code)
            if matches:
                matched_count += 1
                hit_counts += min(len(matches), 5)

        # Baseline score from pattern diversity (70% weight)
        pattern_ratio = matched_count / total_patterns
        # Frequency score from match volume (30% weight, max 20 hits)
        frequency_ratio = min(hit_counts / 20.0, 1.0)

        score = (pattern_ratio * 0.7) + (frequency_ratio * 0.3)
        return round(min(max(score, 0.0), 1.0), 4)
