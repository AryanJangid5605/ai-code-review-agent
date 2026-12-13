import pytest

from submission.source_repair import repair_source


@pytest.mark.parametrize(("source", "language", "expected"), [
    ("def answer():\n    return 42\n    pass  # keep\n", "python",
     "def answer():\n    return 42\n    # keep\n"),
    ('public class Demo { String label = "caf\u00e9" }', "java",
     'public class Demo { String label = "caf\u00e9"; }'),
])
def test_supported_fixes_preserve_surrounding_source(source, language, expected):
    revised, changes = repair_source(source, language)
    assert revised == expected
    assert len(changes) == 1
    assert repair_source(revised, language) == (revised, [])


@pytest.mark.parametrize("source", [
    "def broken(",
    "def example():\n    return 1\n    call()\n",
    "def answer():\n    if True:\n        return 1\n    pass\n",
])
def test_unmatched_or_ambiguous_cases_are_unchanged(source):
    assert repair_source(source, "python") == (source, [])
