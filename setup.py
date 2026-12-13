"""Setup script for the AI Code Review & Security Analysis Agent package."""

from pathlib import Path
from setuptools import find_packages, setup


def read_requirements() -> list[str]:
    """Read dependencies from requirements.txt."""
    req_file = Path(__file__).parent / "requirements.txt"
    if not req_file.is_file():
        return []
    with open(req_file, "r", encoding="utf-8") as f:
        return [
            line.strip()
            for line in f
            if line.strip() and not line.startswith("#")
        ]


setup(
    name="ai-code-review-agent",
    version="0.1.0",
    description="AI Code Review & Security Analysis Agent",
    python_requires=">=3.9",
    install_requires=read_requirements(),
    packages=find_packages(),
)
