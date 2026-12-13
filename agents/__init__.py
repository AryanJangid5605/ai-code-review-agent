"""
Agents Module for AI Code Review & Security Analysis Agent.

Exports:
- BaseAgent: Abstract foundation class for specialized agents
- CodeAnalysisAgent: Agent for structure, complexity, and smell analysis
- SecurityAgent: SAST agent scanning for OWASP Top 10 vulnerabilities
- RemediationAgent: Agent generating fix guidance and replacement snippets
- PRSummaryAgent: Agent generating GitHub/GitLab PR review reports
- AgentOrchestrator: Coordinates multi-agent pipeline execution
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from models.findings import Finding, Severity, FindingCategory

from .base_agent import BaseAgent
from .code_analysis_agent import CodeAnalysisAgent
from .security_agent import SecurityAgent
from .remediation_agent import RemediationAgent
from .pr_summary_agent import PRSummaryAgent
from .orchestrator import AgentOrchestrator

__all__ = [
    "BaseAgent",
    "CodeAnalysisAgent",
    "SecurityAgent",
    "RemediationAgent",
    "PRSummaryAgent",
    "AgentOrchestrator",
]
