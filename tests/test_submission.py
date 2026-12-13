"""Tests for the Code Submission module."""

import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from submission.code_submit import CodeSubmitter
from submission.syntax_validator import SyntaxValidator
from submission.language_detector import LanguageDetector
from models.submission import CodeSubmission, SubmissionMethod


# ───────────────────── CodeSubmitter Tests ─────────────────────


class TestCodeSubmitter:
    """Tests for the CodeSubmitter class."""

    def setup_method(self):
        self.submitter = CodeSubmitter()

    def test_submit_valid_python_code(self):
        """Submit valid Python code and verify CodeSubmission fields."""
        code = '''
def hello(name):
    """Greet someone."""
    print(f"Hello, {name}!")

class Calculator:
    def add(self, a, b):
        return a + b
'''
        submission = self.submitter.submit_code(code, language="python")

        assert isinstance(submission, CodeSubmission)
        assert submission.is_valid is True
        assert submission.language == "python"
        assert submission.source_code == code.strip() or submission.source_code == code
        assert submission.submission_method == SubmissionMethod.PASTE
        assert len(submission.validation_errors) == 0
        assert submission.id is not None

    def test_submit_valid_java_code(self):
        """Submit valid Java code and verify CodeSubmission fields."""
        code = '''
public class HelloWorld {
    public static void main(String[] args) {
        System.out.println("Hello, World!");
    }

    public int add(int a, int b) {
        return a + b;
    }
}
'''
        submission = self.submitter.submit_code(code, language="java")

        assert isinstance(submission, CodeSubmission)
        assert submission.is_valid is True
        assert submission.language == "java"
        assert submission.submission_method == SubmissionMethod.PASTE

    def test_submit_invalid_python_syntax(self):
        """Submit Python code with syntax errors."""
        code = '''
def broken_function(
    print("missing closing paren"
'''
        submission = self.submitter.submit_code(code, language="python")

        assert submission.is_valid is False
        assert len(submission.validation_errors) > 0

    def test_submit_empty_code(self):
        """Submit empty string."""
        submission = self.submitter.submit_code("", language="python")

        assert submission.is_valid is False
        assert len(submission.validation_errors) > 0

    def test_submit_file_python(self):
        """Submit file bytes with .py filename."""
        code = b'def foo():\n    return 42\n'
        submission = self.submitter.submit_file(code, "example.py")

        assert isinstance(submission, CodeSubmission)
        assert submission.language == "python"
        assert submission.submission_method == SubmissionMethod.FILE_UPLOAD
        assert submission.filename == "example.py"

    def test_submit_file_java(self):
        """Submit file bytes with .java filename."""
        code = b'public class Test {\n    public void run() {}\n}\n'
        submission = self.submitter.submit_file(code, "Test.java")

        assert isinstance(submission, CodeSubmission)
        assert submission.language == "java"

    def test_unsupported_extension(self):
        """Submit file with unsupported extension."""
        code = b'console.log("hello");'
        with pytest.raises((ValueError, Exception)):
            self.submitter.submit_file(code, "script.js")

    def test_auto_detect_python(self):
        """Submit code without specifying language, expect Python detection."""
        code = '''
import os

def process_files(directory):
    for filename in os.listdir(directory):
        with open(filename) as f:
            print(f.read())
'''
        submission = self.submitter.submit_code(code)

        assert submission.language == "python"

    def test_auto_detect_java(self):
        """Submit code without specifying language, expect Java detection."""
        code = '''
import java.util.ArrayList;

public class DataProcessor {
    private ArrayList<String> items;

    public void processAll() {
        for (String item : items) {
            System.out.println(item);
        }
    }
}
'''
        submission = self.submitter.submit_code(code)

        assert submission.language == "java"


# ───────────────────── LanguageDetector Tests ─────────────────────


class TestLanguageDetector:
    """Tests for the LanguageDetector class."""

    def setup_method(self):
        self.detector = LanguageDetector()

    def test_detect_python_from_filename(self):
        result = self.detector.detect("", filename="script.py")
        assert result == "python"

    def test_detect_java_from_filename(self):
        result = self.detector.detect("", filename="Main.java")
        assert result == "java"

    def test_detect_python_from_content(self):
        code = "def hello():\n    print('world')\n"
        result = self.detector.detect(code)
        assert result == "python"

    def test_detect_java_from_content(self):
        code = "public class Main {\n    public static void main(String[] args) {}\n}\n"
        result = self.detector.detect(code)
        assert result == "java"
