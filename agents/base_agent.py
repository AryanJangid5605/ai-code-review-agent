"""
Base Agent Module for AI Code Review & Security Analysis Agent.

Defines the abstract base class and common interface for all specialized agents,
including prompt template scaffolding and finding creation utilities.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from models.findings import Finding, Severity, FindingCategory

from abc import ABC, abstractmethod
from typing import List, Optional, Dict, Any


class BaseAgent(ABC):
    """
    Abstract Base Class for analysis, security, remediation, and summary agents.
    
    Attributes:
        name (str): The unique name or identifier of the agent.
        description (str): Description of the agent's responsibilities.
        system_prompt (str): Base system prompt template for LLM interactions.
        analysis_prompt_template (str): User/Task prompt template for LLM analysis.
    """

    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description
        self.system_prompt: str = (
            f"You are {name}, a specialized software engineering agent.\n"
            f"Role: {description}\n"
            "Provide precise, actionable analysis following industry security and quality standards."
        )
        self.analysis_prompt_template: str = (
            "Analyze the following {language} code:\n\n"
            "```{language}\n"
            "{code}\n"
            "```\n\n"
            "Identify issues, vulnerabilities, and improvement opportunities."
        )

    @abstractmethod
    def analyze(self, code: str, language: str, **kwargs) -> List[Finding]:
        """
        Analyze code and return detected findings.

        Args:
            code (str): Source code string to inspect.
            language (str): Programming language (e.g., 'python', 'java', 'javascript').
            **kwargs: Additional parameters (e.g. existing findings, configuration options).

        Returns:
            List[Finding]: List of Finding instances.
        """
        pass

    def _create_finding(
        self,
        title: str,
        description: str,
        severity: Any,
        category: Any,
        line_number: Optional[int] = None,
        cwe_id: Optional[str] = None,
        owasp_category: Optional[str] = None,
        recommendation: Optional[str] = None,
        fix_snippet: Optional[str] = None,
        file_path: Optional[str] = None,
        **kwargs
    ) -> Finding:
        """
        Helper method to construct a typed Finding object with normalized enum values.

        Args:
            title (str): Short summary of the finding.
            description (str): Detailed explanation of the issue.
            severity (Severity or str): Severity level (CRITICAL, HIGH, MEDIUM, LOW, INFO).
            category (FindingCategory or str): Category of finding.
            line_number (int, optional): Line number in source code.
            cwe_id (str, optional): Common Weakness Enumeration identifier (e.g., 'CWE-89').
            owasp_category (str, optional): OWASP Top 10 category (e.g., 'A03:2021-Injection').
            recommendation (str, optional): Actionable remediation instructions.
            fix_snippet (str, optional): Recommended code snippet replacement.
            file_path (str, optional): Path to file under review.
            **kwargs: Extra metadata dictionary or attributes.

        Returns:
            Finding: The constructed Finding instance.
        """
        # Normalize severity
        if isinstance(severity, Severity):
            norm_severity = severity
        elif isinstance(severity, str):
            norm_severity = Severity.__members__.get(severity.strip().upper(), Severity.INFO)
        else:
            norm_severity = Severity.INFO

        # Normalize category
        if isinstance(category, FindingCategory):
            norm_category = category
        elif isinstance(category, str):
            norm_category = FindingCategory.__members__.get(category.strip().upper(), FindingCategory.OTHER)
        else:
            norm_category = FindingCategory.OTHER

        metadata = dict(kwargs.get("metadata", {}))
        for k, v in kwargs.items():
            if k != "metadata":
                metadata[k] = v

        return Finding(
            title=title,
            description=description,
            severity=norm_severity,
            category=norm_category,
            line_number=line_number,
            cwe_id=cwe_id,
            owasp_category=owasp_category,
            recommendation=recommendation or "Review the flagged code in context.",
            fix_snippet=fix_snippet,
            file_path=file_path,
            metadata=metadata,
        )

    def format_prompt(self, code: str, language: str, **kwargs) -> str:
        """
        Helper method to format the analysis prompt template for future LLM execution.
        """
        return self.analysis_prompt_template.format(
            code=code,
            language=language,
            **kwargs
        )

    def call_llm_scaffold(self, prompt: str, **kwargs) -> Optional[str]:
        """
        Scaffold method for Google Generative AI (gemini) integration.
        In Milestone 1, agents use rule-based analysis; this method outlines the
        LLM invocation contract for future milestones.
        """
        # Planned integration:
        # import google.generativeai as genai
        # model = genai.GenerativeModel(model_name="gemini-1.5-pro", system_instruction=self.system_prompt)
        # response = model.generate_content(prompt)
        # return response.text
        return None
