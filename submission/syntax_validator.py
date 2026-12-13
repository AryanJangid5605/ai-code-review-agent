"""
Syntax Validator Module for AI Code Review & Security Analysis Agent.

Provides syntax and structural validation for Python and Java code submissions.
"""
from __future__ import annotations
import tree_sitter_java
from tree_sitter import Language, Parser
from typing import List, Tuple


def parse_java(source_code: str):
    """Return the Java syntax-tree root for validation and repair."""
    parser = Parser(Language(tree_sitter_java.language()))
    return parser.parse(source_code.encode("utf-8")).root_node


class SyntaxValidator:
    """
    Validates syntax and structural integrity for supported programming languages.
    """

    MAX_LINE_LENGTH = 500

    def validate(self, source_code: str, language: str) -> Tuple[bool, List[str]]:
        """
        Dispatch validation to language-specific validator.
        
        Args:
            source_code (str): The code to validate.
            language (str): The programming language ("python" or "java").
            
        Returns:
            Tuple[bool, List[str]]: (is_valid, list_of_error_messages)
        """
        if not language or not isinstance(language, str):
            return False, ["Language must be specified for validation."]

        lang = language.strip().lower()
        if lang == "python":
            return self._validate_python(source_code)
        elif lang == "java":
            return self._validate_java(source_code)
        else:
            return False, [
                f"Unsupported language '{language}'. Supported languages are 'python' and 'java'."
            ]

    def _validate_python(self, source_code: str) -> Tuple[bool, List[str]]:
        """
        Validate Python code using compile-time and structural checks.
        
        Checks for:
        - Empty code
        - Null bytes
        - Extremely long lines (>500 chars)
        - Python compile-time syntax errors
        
        Args:
            source_code (str): Python source code string.
            
        Returns:
            Tuple[bool, List[str]]: (is_valid, error_messages)
        """
        errors: List[str] = []

        if not source_code or not source_code.strip():
            return False, ["Source code is empty."]

        if "\x00" in source_code:
            errors.append("Source code contains invalid null bytes (\\x00).")

        # Line length checks
        for idx, line in enumerate(source_code.splitlines(), start=1):
            if len(line) > self.MAX_LINE_LENGTH:
                errors.append(
                    f"Line {idx} exceeds maximum allowed length of {self.MAX_LINE_LENGTH} characters ({len(line)} chars)."
                )

        # Compilation checks syntax and scope rules without running the source.
        try:
            compile(source_code, "<submission>", "exec", dont_inherit=True)
        except SyntaxError as e:
            lineno = e.lineno if e.lineno is not None else "unknown"
            offset = e.offset if e.offset is not None else "unknown"
            errors.append(f"Python SyntaxError at line {lineno}, column {offset}: {e.msg}")
        except Exception as e:
            errors.append(f"Python syntax validation error: {str(e)}")

        return len(errors) == 0, errors

    def _validate_java(self, source_code: str) -> Tuple[bool, List[str]]:
        """Parse Java source without compiling or executing submitted code."""
        if not source_code or not source_code.strip():
            return False, ["Source code is empty."]

        errors = []
        if "\x00" in source_code:
            errors.append("Source code contains invalid null bytes.")
        for line_number, line in enumerate(source_code.splitlines(), start=1):
            if len(line) > self.MAX_LINE_LENGTH:
                errors.append(
                    f"Line {line_number} exceeds {self.MAX_LINE_LENGTH} characters."
                )

        root = parse_java(source_code)
        if root.has_error:
            pending = [root]
            while pending and len(errors) < 10:
                node = pending.pop()
                if node.is_error or node.is_missing:
                    point = node.start_point
                    reason = f"Expected {node.type!r}" if node.is_missing else "Unexpected syntax"
                    errors.append(
                        f"Java syntax error at line {point.row + 1}, column {point.column + 1}: {reason}."
                    )
                else:
                    pending.extend(child for child in reversed(node.children) if child.has_error)
        return not errors, errors
