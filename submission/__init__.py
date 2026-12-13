"""
Submission package for AI Code Review & Security Analysis Agent.

Exports CodeSubmitter, SyntaxValidator, and LanguageDetector.
"""
import sys
import os

# Ensure package root is in search path
_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _root not in sys.path:
    sys.path.insert(0, _root)

try:
    from submission.code_submit import CodeSubmitter
    from submission.syntax_validator import SyntaxValidator
    from submission.language_detector import LanguageDetector
except ImportError:
    from .code_submit import CodeSubmitter
    from .syntax_validator import SyntaxValidator
    from .language_detector import LanguageDetector

__all__ = [
    "CodeSubmitter",
    "SyntaxValidator",
    "LanguageDetector",
]
