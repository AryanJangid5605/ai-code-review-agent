"""Tests for the SyntaxValidator module."""

import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from submission.syntax_validator import SyntaxValidator


class TestSyntaxValidator:
    """Tests for the SyntaxValidator class."""

    def setup_method(self):
        self.validator = SyntaxValidator()

    # ─────────── Python Validation ───────────

    def test_valid_python_simple(self):
        """Valid simple Python function."""
        code = 'def hello():\n    return "world"\n'
        is_valid, errors = self.validator.validate(code, "python")
        assert is_valid is True
        assert len(errors) == 0

    def test_valid_python_class(self):
        """Valid Python class with methods."""
        code = '''
class Calculator:
    def __init__(self):
        self.result = 0

    def add(self, a, b):
        return a + b

    def subtract(self, a, b):
        return a - b
'''
        is_valid, errors = self.validator.validate(code, "python")
        assert is_valid is True

    def test_valid_python_complex(self):
        """Valid complex Python with imports, decorators, and comprehensions."""
        code = '''
import os
from typing import List, Optional

def process(items: List[str]) -> Optional[str]:
    filtered = [x for x in items if x.startswith("test")]
    return filtered[0] if filtered else None

@property
def name(self):
    return self._name
'''
        is_valid, errors = self.validator.validate(code, "python")
        assert is_valid is True

    def test_invalid_python_missing_colon(self):
        """Python with missing colon after def."""
        code = 'def hello()\n    return "world"\n'
        is_valid, errors = self.validator.validate(code, "python")
        assert is_valid is False
        assert len(errors) > 0

    def test_invalid_python_unmatched_paren(self):
        """Python with unmatched parenthesis."""
        code = 'print("hello"\n'
        is_valid, errors = self.validator.validate(code, "python")
        assert is_valid is False

    def test_invalid_python_bad_indentation(self):
        """Python with indentation error."""
        code = 'def hello():\nreturn "world"\n'
        is_valid, errors = self.validator.validate(code, "python")
        assert is_valid is False

    # ─────────── Java Validation ───────────

    def test_valid_java_class(self):
        """Valid Java class."""
        code = '''
public class HelloWorld {
    public static void main(String[] args) {
        System.out.println("Hello, World!");
    }
}
'''
        is_valid, errors = self.validator.validate(code, "java")
        assert is_valid is True

    def test_valid_java_with_methods(self):
        """Valid Java class with multiple methods."""
        code = '''
public class Calculator {
    private int result;

    public int add(int a, int b) {
        return a + b;
    }

    public int subtract(int a, int b) {
        return a - b;
    }
}
'''
        is_valid, errors = self.validator.validate(code, "java")
        assert is_valid is True

    def test_invalid_java_unbalanced_braces(self):
        """Java with unbalanced curly braces."""
        code = '''
public class Broken {
    public void method() {
        System.out.println("missing brace");
    
}
'''
        is_valid, errors = self.validator.validate(code, "java")
        assert is_valid is False

    # ─────────── Edge Cases ───────────

    def test_empty_code(self):
        """Empty string should be invalid."""
        is_valid, errors = self.validator.validate("", "python")
        assert is_valid is False

    def test_whitespace_only(self):
        """Whitespace-only code should be invalid."""
        is_valid, errors = self.validator.validate("   \n\n  \t  ", "python")
        assert is_valid is False

    def test_python_with_valid_but_unusual_syntax(self):
        """Valid but unusual Python (one-liner, walrus operator, etc.)."""
        code = 'x = [y := 10, y + 1, y + 2]\n'
        is_valid, errors = self.validator.validate(code, "python")
        assert is_valid is True
