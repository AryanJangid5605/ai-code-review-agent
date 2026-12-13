"""
Code Analysis Agent for AI Code Review & Security Analysis Agent.

Analyzes code structure, identifies code smells, excessive function length,
cyclomatic complexity, naming conventions, and technical debt markers.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from models.findings import Finding, Severity, FindingCategory
from agents.base_agent import BaseAgent

import ast
import re
from submission.source_repair import mutable_defaults
from typing import List, Dict, Any, Tuple, Optional, Set


class CodeAnalysisAgent(BaseAgent):
    """
    Agent focused on static code quality, structure, complexity, and maintainability.
    """

    SYSTEM_PROMPT = (
        "You are an expert Software Architecture & Code Quality Agent.\n"
        "Your task is to analyze code structure, detect maintainability anti-patterns, "
        "identify excessive complexity, flag naming convention violations, and spot code smells.\n"
        "Provide specific line numbers, concrete explanations, and clean refactoring patterns."
    )

    CODE_ANALYSIS_PROMPT_TEMPLATE = (
        "Perform a comprehensive code quality analysis on this {language} snippet:\n\n"
        "```{language}\n"
        "{code}\n"
        "```\n\n"
        "Focus on:\n"
        "1. Function length (> 50 lines)\n"
        "2. Cognitive and cyclomatic complexity (deep nesting > 4 levels, high branch count)\n"
        "3. Naming convention inconsistencies and non-descriptive variables\n"
        "4. Code smells (dead code, empty catch blocks, commented-out code, TODO/FIXME markers)\n"
        "Return findings in structured JSON format."
    )

    def __init__(self, name: str = "CodeAnalysisAgent", description: str = "Analyzes code structure, code smells, and complexity issues."):
        super().__init__(name=name, description=description)
        self.system_prompt = self.SYSTEM_PROMPT
        self.analysis_prompt_template = self.CODE_ANALYSIS_PROMPT_TEMPLATE

    def analyze(self, code: str, language: str, **kwargs) -> List[Finding]:
        """
        Analyze code structure, complexity, naming, and code smells.

        Args:
            code (str): Source code to review.
            language (str): Language identifier (e.g. 'python', 'javascript', 'java').
            **kwargs: Extra analysis flags.

        Returns:
            List[Finding]: Combined list of code quality findings.
        """
        findings: List[Finding] = []
        lang_lower = (language or "python").strip().lower()

        findings.extend(self._check_function_length(code, lang_lower))
        findings.extend(self._check_complexity(code, lang_lower))
        findings.extend(self._check_naming_conventions(code, lang_lower))
        findings.extend(self._check_code_smells(code, lang_lower))
        if lang_lower in ("python", "py"):
            try:
                tree = ast.parse(code)
            except SyntaxError:
                return findings
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    findings.extend(self._check_list_to_mapping(node))
                    for parameter, default in mutable_defaults(node):
                        findings.append(self._create_finding(
                            title=f"Mutable default argument: {parameter.arg}",
                            description="Python reuses this collection across calls that omit the argument.",
                            severity=Severity.MEDIUM,
                            category=FindingCategory.CODE_SMELL,
                            line_number=default.lineno,
                            recommendation="Initialize a fresh collection inside the function for each omitted argument.",
                            default_collection={ast.List: "[]", ast.Dict: "{}", ast.Set: "set()"}[type(default)],
                        ))
                if isinstance(node, ast.Compare):
                    findings.extend(self._check_python_contract(node))

        return findings

    def _check_list_to_mapping(self, function) -> List[Finding]:
        """Flag list elements used as unique keys in a returned dictionary."""
        list_arguments = {
            parameter.arg for parameter in function.args.posonlyargs + function.args.args
            if isinstance(parameter.annotation, ast.Subscript)
            and isinstance(parameter.annotation.value, ast.Name)
            and parameter.annotation.value.id == "list"
        }
        if not list_arguments or not isinstance(function.body[-1], ast.Return):
            return []
        returned = function.body[-1].value
        if not isinstance(returned, ast.Name):
            return []
        findings = []
        for loop in function.body:
            if not isinstance(loop, ast.For) or not isinstance(loop.target, ast.Name):
                continue
            if not isinstance(loop.iter, ast.Name) or loop.iter.id not in list_arguments:
                continue
            for statement in loop.body:
                if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
                    continue
                target = statement.targets[0]
                if (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.value, ast.Name) and target.value.id == returned.id
                    and isinstance(target.slice, ast.Name) and target.slice.id == loop.target.id
                ):
                    findings.append(self._create_finding(
                        title="Duplicate list entries can overwrite results",
                        description="Repeated keys overwrite earlier entries in the returned mapping.",
                        severity=Severity.LOW, category=FindingCategory.BEST_PRACTICE,
                        line_number=statement.lineno,
                        recommendation="If each input must be unique, validate duplicates before building the mapping.",
                    ))
        return findings

    def _check_python_contract(self, node: ast.Compare) -> List[Finding]:
        """Flag narrow patterns whose correctness depends on the caller's contract."""
        if len(node.ops) != 1 or not isinstance(node.left, ast.Call):
            return []
        call = node.left
        right = node.comparators[0]
        if (
            isinstance(node.ops[0], ast.Eq)
            and isinstance(right, ast.Constant) and right.value == 200
            and isinstance(call.func, ast.Name) and call.func.id == "getattr"
            and len(call.args) >= 2 and isinstance(call.args[1], ast.Constant)
            and call.args[1].value == "status_code"
        ):
            title = "HTTP success check accepts only 200"
            description = "Other successful status codes return False under this check."
            recommendation = "Check the endpoint contract. Use an explicit set of accepted statuses or a 2xx check if the endpoint accepts the full range."
        elif (
            isinstance(node.ops[0], ast.NotIn)
            and isinstance(call.func, ast.Attribute) and call.func.attr == "get"
            and len(call.args) == 1 and not call.keywords
            and isinstance(call.args[0], ast.Constant) and call.args[0].value == "id"
        ):
            title = "Missing ID can pass the exclusion filter"
            description = "A missing ID evaluates to None and passes the filter whenever None is absent from the exclusion collection."
            recommendation = "Define how missing IDs should be handled. If an ID is required, validate it before applying this filter."
        else:
            return []
        return [self._create_finding(
            title=title, description=description, severity=Severity.LOW,
            category=FindingCategory.BEST_PRACTICE, line_number=node.lineno,
            recommendation=recommendation,
        )]

    def _check_function_length(self, code: str, language: str) -> List[Finding]:
        """
        Detects functions exceeding 50 lines.
        Supports Python indentation-based blocks and C/Java/JS bracket-based blocks.
        """
        findings: List[Finding] = []
        lines = code.splitlines()
        n_lines = len(lines)

        if language in ("python", "py"):
            func_pattern = re.compile(r"^(\s*)(?:async\s+)?def\s+([a-zA-Z_]\w*)\s*\(")
            i = 0
            while i < n_lines:
                line = lines[i]
                match = func_pattern.match(line)
                if match:
                    base_indent = len(match.group(1))
                    func_name = match.group(2)
                    start_line = i + 1
                    j = i + 1
                    
                    # Scan until indentation drops back to base level or lower
                    while j < n_lines:
                        curr = lines[j]
                        stripped = curr.strip()
                        if stripped and not stripped.startswith("#"):
                            curr_indent = len(curr) - len(curr.lstrip())
                            if curr_indent <= base_indent:
                                break
                        j += 1

                    func_len = j - i
                    if func_len > 50:
                        findings.append(self._create_finding(
                            title=f"Function Length: '{func_name}' exceeds 50 lines ({func_len} lines)",
                            description=(
                                f"Function '{func_name}' at line {start_line} spans {func_len} lines. "
                                "Functions exceeding 50 lines violate the Single Responsibility Principle "
                                "and are harder to maintain, test, and understand."
                            ),
                            severity=Severity.MEDIUM,
                            category=FindingCategory.DESIGN_ISSUE,
                            line_number=start_line,
                            recommendation=f"Refactor '{func_name}' using Extract Method pattern into smaller modular helper functions.",
                            fix_snippet=f"# Extract sub-operations from '{func_name}' into dedicated functions under 30 lines each."
                        ))
                    i = j - 1
                i += 1
        else:
            # Brace-based languages (Java, JS, C, TS, Go, etc.)
            func_pattern = re.compile(
                r"(?:function\s+([a-zA-Z_]\w*)|([a-zA-Z_]\w*)\s*\([^)]*\)\s*(?:throws\s+[\w\s,]+)?\{)"
            )
            i = 0
            while i < n_lines:
                line = lines[i]
                match = func_pattern.search(line)
                if match and "{" in line:
                    func_name = match.group(1) or match.group(2) or "anonymous_function"
                    start_line = i + 1
                    brace_count = line.count("{") - line.count("}")
                    j = i + 1
                    while j < n_lines and brace_count > 0:
                        brace_count += lines[j].count("{") - lines[j].count("}")
                        j += 1

                    func_len = j - i
                    if func_len > 50:
                        findings.append(self._create_finding(
                            title=f"Function Length: '{func_name}' exceeds 50 lines ({func_len} lines)",
                            description=(
                                f"Function '{func_name}' at line {start_line} contains {func_len} lines. "
                                "Functions over 50 lines increase defect likelihood and complicate unit testing."
                            ),
                            severity=Severity.MEDIUM,
                            category=FindingCategory.DESIGN_ISSUE,
                            line_number=start_line,
                            recommendation=f"Break down '{func_name}' into cohesive, smaller helper methods.",
                        ))
                    i = max(i, j - 1)
                i += 1

        return findings

    def _check_complexity(self, code: str, language: str) -> List[Finding]:
        """
        Detects deeply nested code (> 4 levels) and counts branching statements
        (cyclomatic complexity).
        """
        findings: List[Finding] = []
        lines = code.splitlines()
        lang_is_python = language in ("python", "py")

        # 1. Deep nesting detection
        deep_nesting_reported = False
        depth = 0
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue

            if lang_is_python:
                # 4 spaces per indentation level -> 4 levels = 16 spaces; > 4 levels is >= 20 spaces
                indent_spaces = len(line) - len(line.lstrip(" "))
                indent_tabs = len(line) - len(line.lstrip("\t"))
                level = (indent_spaces // 4) + indent_tabs
                if level > 4 and not deep_nesting_reported:
                    findings.append(self._create_finding(
                        title=f"Deeply Nested Code ({level} levels)",
                        description=(
                            f"Line {idx + 1} is nested {level} levels deep. "
                            "Excessive nesting (>4 levels) impairs readability and indicates high cognitive load."
                        ),
                        severity=Severity.MEDIUM,
                        category=FindingCategory.COMPLEXITY,
                        line_number=idx + 1,
                        recommendation="Flatten control flow using guard clauses (early returns) or extract nested blocks into helper functions.",
                        fix_snippet="# Use guard clauses:\nif not condition:\n    return\n# proceed with un-nested logic"
                    ))
                    deep_nesting_reported = True
            else:
                depth += line.count("{") - line.count("}")
                if depth > 4 and not deep_nesting_reported:
                    findings.append(self._create_finding(
                        title=f"Deeply Nested Block ({depth} levels)",
                        description=(
                            f"Block at line {idx + 1} has brace nesting depth of {depth}. "
                            "Nesting beyond 4 levels makes logic error-prone and difficult to branch-test."
                        ),
                        severity=Severity.MEDIUM,
                        category=FindingCategory.COMPLEXITY,
                        line_number=idx + 1,
                        recommendation="Refactor nested conditionals using early returns or polymorphism.",
                    ))
                    deep_nesting_reported = True

        # 2. Branch counting (Cyclomatic complexity)
        branch_patterns = [
            r"\bif\b", r"\belif\b", r"\belse\s+if\b", r"\bfor\b",
            r"\bwhile\b", r"\bcase\b", r"\bcatch\b", r"\bexcept\b",
            r"\&\&", r"\|\|", r"\band\b", r"\bor\b", r"\?\s*[^:]+:"
        ]
        # SQL placeholders and keywords inside Python strings aren't branches.
        try:
            tree = ast.parse(code) if lang_is_python else None
        except (SyntaxError, ValueError, RecursionError):
            tree = None
        if tree is not None:
            decisions = (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While,
                         ast.ExceptHandler, ast.match_case, ast.comprehension)
            total_branches = sum(
                len(node.values) - 1 if isinstance(node, ast.BoolOp)
                else 1 + len(node.ifs) if isinstance(node, ast.comprehension)
                else int(isinstance(node, decisions))
                for node in ast.walk(tree)
            )
        else:
            total_branches = sum(len(re.findall(pattern, code)) for pattern in branch_patterns)

        # Baseline linear path is 1. If branches > 10, flag high complexity
        if total_branches >= 10:
            findings.append(self._create_finding(
                title=f"High Cyclomatic Complexity ({total_branches} branch points)",
                description=(
                    f"Code contains {total_branches} conditional branch/decision points. "
                    "High cyclomatic complexity (>10) severely impairs testability and increases regression risk."
                ),
                severity=Severity.HIGH if total_branches >= 20 else Severity.MEDIUM,
                category=FindingCategory.COMPLEXITY,
                line_number=1,
                recommendation="Decompose complex decision trees into separate strategy classes, lookup dispatch tables, or smaller methods.",
                fix_snippet="# Replace multi-branch ladders with a dictionary/map dispatch pattern"
            ))

        return findings

    def _check_naming_conventions(self, code: str, language: str) -> List[Finding]:
        """
        Checks for single-letter variable names and inconsistent casing.
        """
        findings: List[Finding] = []
        lines = code.splitlines()
        lang_is_python = language in ("python", "py")

        # Allowed single-letter variables in common loops/idioms
        allowed_single = {"i", "j", "k", "n", "m", "v", "k", "_", "e", "f", "x", "y"}

        single_var_pattern = re.compile(
            r"^\s*(?:(?:let|const|var|int|float|double|String|boolean)\s+)?\b([a-zA-Z])\s*=\s*(?!=\s*)[^=\n]+"
        )

        camel_case_func_pattern = re.compile(r"^\s*def\s+([a-z]+[A-Z]\w*)\s*\(")
        pascal_case_class_pattern = re.compile(r"^\s*class\s+([a-z_]\w*)\s*[:\(]")

        for idx, line in enumerate(lines):
            line_no = idx + 1
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue

            # Check single letter variables
            var_match = single_var_pattern.search(line)
            if var_match:
                var_name = var_match.group(1)
                # Filter out standard loops like 'for i in range'
                if not re.search(r"\bfor\s+" + var_name + r"\b", line):
                    if var_name.lower() not in {"i", "j", "k", "_"} and var_name not in ("e", "ex"):
                        findings.append(self._create_finding(
                            title=f"Non-descriptive Single-Letter Variable: '{var_name}'",
                            description=(
                                f"Variable '{var_name}' on line {line_no} uses a single-letter name. "
                                "Non-descriptive variable names obscure code intent and diminish maintainability."
                            ),
                            severity=Severity.LOW,
                            category=FindingCategory.BEST_PRACTICE,
                            line_number=line_no,
                            recommendation=f"Rename '{var_name}' to clearly convey the entity or value it holds (e.g. 'user_count', 'file_buffer').",
                        ))

            # Python specific casing checks
            if lang_is_python:
                # PEP8: function names should be snake_case
                func_match = camel_case_func_pattern.match(line)
                if func_match:
                    bad_func = func_match.group(1)
                    s1 = re.sub('(.)([A-Z][a-z]+)', r'\1_\2', bad_func)
                    suggested_snake = re.sub('([a-z0-9])([A-Z])', r'\1_\2', s1).lower()
                    findings.append(self._create_finding(
                        title=f"Inconsistent Function Casing: '{bad_func}' (PEP 8 violation)",
                        description=(
                            f"Function '{bad_func}' at line {line_no} uses camelCase. "
                            "PEP 8 style guide recommends snake_case for Python functions and methods."
                        ),
                        severity=Severity.LOW,
                        category=FindingCategory.BEST_PRACTICE,
                        line_number=line_no,
                        recommendation=f"Rename '{bad_func}' to snake_case: '{suggested_snake}'.",
                        fix_snippet=f"def {suggested_snake}(*args, **kwargs):\n    ...  # Keep the original parameters and body"
                    ))

                # PEP8: Class names should be PascalCase
                class_match = pascal_case_class_pattern.match(line)
                if class_match:
                    bad_class = class_match.group(1)
                    if not bad_class.startswith("__"):
                        suggested_pascal = "".join(word.capitalize() for word in bad_class.split("_"))
                        findings.append(self._create_finding(
                            title=f"Inconsistent Class Casing: '{bad_class}' should use PascalCase",
                            description=(
                                f"Class '{bad_class}' at line {line_no} does not follow PascalCase/CapWords convention."
                            ),
                            severity=Severity.LOW,
                            category=FindingCategory.BEST_PRACTICE,
                            line_number=line_no,
                            recommendation=f"Rename class '{bad_class}' to PascalCase: '{suggested_pascal}'.",
                            fix_snippet=f"class {suggested_pascal}:"
                        ))

        return findings

    def _check_code_smells(self, code: str, language: str) -> List[Finding]:
        """
        Checks for duplicate code blocks, dead code patterns, excessive comments,
        and TODO/FIXME/HACK debt markers.
        """
        findings: List[Finding] = []
        lines = code.splitlines()
        n_lines = len(lines)

        # 1. TODO/FIXME/HACK markers
        marker_pattern = re.compile(
            r"(?:#|//|/\*)\s*(TODO|FIXME|HACK|XXX|BUG)\b:?\s*(.*)",
            re.IGNORECASE
        )
        for idx, line in enumerate(lines):
            match = marker_pattern.search(line)
            if match:
                marker = match.group(1).upper()
                msg = match.group(2).strip() or "No description provided."
                # Clean up any trailing comment markers
                msg = msg.rstrip("*/").strip()
                findings.append(self._create_finding(
                    title=f"Technical Debt Marker: {marker}",
                    description=f"{marker} comment at line {idx + 1}: '{msg}'.",
                    severity=Severity.INFO,
                    category=FindingCategory.CODE_SMELL,
                    line_number=idx + 1,
                    recommendation="Check whether the behavior described by this comment still needs attention.",
                ))

        # 2. Dead code patterns
        # 2a. Empty exception handlers (swallowed errors)
        empty_catch_py = re.compile(r"except\s*.*:\s*(?:pass|\.\.\.)")
        empty_catch_c = re.compile(r"catch\s*\([^)]*\)\s*\{\s*\}")
        for idx, line in enumerate(lines):
            if empty_catch_py.search(line) or empty_catch_c.search(line):
                findings.append(self._create_finding(
                    title="Empty Exception Handler (Swallowed Error)",
                    description=(
                        f"Line {idx + 1} suppresses errors silently without logging or re-raising. "
                        "Swallowing exceptions obscures root causes and leads to silent system corruption."
                    ),
                    severity=Severity.MEDIUM,
                    category=FindingCategory.CODE_SMELL,
                    line_number=idx + 1,
                    recommendation="Log the exception with traceback or handle specific expected exceptions appropriately.",
                    fix_snippet="except SpecificException as e:\n    logger.error('Failed to execute operation: %s', e)\n    raise"
                ))

        # 2b. Unreachable code after return/raise/break
        terminal_line = None
        block_depth = 0
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue

            depth = len(line) - len(line.lstrip()) if language in ("python", "py") else block_depth
            block_depth += stripped.count("{") - stripped.count("}")
            if terminal_line is not None:
                if depth == terminal_line and not re.match(
                    r"^(?:[{}]|elif\b|else\b|except\b|finally\b|catch\b|case\b|default\b)",
                    stripped,
                ):
                    findings.append(self._create_finding(
                        title="Dead Code: Unreachable Statement",
                        description=f"Statement at line {idx + 1} follows an unconditional return/raise and will never execute.",
                        severity=Severity.LOW,
                        category=FindingCategory.CODE_SMELL,
                        line_number=idx + 1,
                        recommendation="Remove or reposition the unreachable code block.",
                    ))
                terminal_line = None

            if re.match(r"^(?:return|raise|throw|break|continue)\b[^:]*$", stripped):
                terminal_line = depth

        # 2c. Unreachable conditionals (if False / if (false))
        unreachable_cond = re.compile(r"^\s*if\s+(?:False|0)\s*:|^\s*if\s*\(\s*(?:false|0)\s*\)")
        for idx, line in enumerate(lines):
            if unreachable_cond.search(line):
                findings.append(self._create_finding(
                    title="Dead Code: Unreachable Condition (Always False)",
                    description=f"Conditional at line {idx + 1} evaluates to false constant; the inner block will never execute.",
                    severity=Severity.LOW,
                    category=FindingCategory.CODE_SMELL,
                    line_number=idx + 1,
                    recommendation="Remove the inactive conditional branch or configure as a dynamic feature flag.",
                ))

        # 3. Excessive comments and commented-out code
        comment_lines = 0
        code_lines = 0
        commented_code_block = 0
        commented_code_start = -1
        code_keywords_in_comments = re.compile(r"^\s*(?:#|//)\s*(?:def|class|import|from|return|if|for|while|var|let|const|public|private)\b")

        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#") or stripped.startswith("//"):
                comment_lines += 1
                if code_keywords_in_comments.match(line):
                    if commented_code_block == 0:
                        commented_code_start = idx + 1
                    commented_code_block += 1
                else:
                    if commented_code_block >= 3:
                        findings.append(self._create_finding(
                            title="Commented-Out Code Block Detected",
                            description=f"Lines {commented_code_start}-{idx} contain commented-out code. Version control should track historical code.",
                            severity=Severity.LOW,
                            category=FindingCategory.CODE_SMELL,
                            line_number=commented_code_start,
                            recommendation="Delete commented-out code blocks to keep the codebase clean.",
                        ))
                    commented_code_block = 0
            else:
                code_lines += 1
                if commented_code_block >= 3:
                    findings.append(self._create_finding(
                        title="Commented-Out Code Block Detected",
                        description=f"Lines {commented_code_start}-{idx} contain commented-out code. Version control should track historical code.",
                        severity=Severity.LOW,
                        category=FindingCategory.CODE_SMELL,
                        line_number=commented_code_start,
                        recommendation="Delete commented-out code blocks to keep the codebase clean.",
                    ))
                commented_code_block = 0

        # Check comment ratio if significant lines
        total_eval = comment_lines + code_lines
        if total_eval > 30 and (comment_lines / total_eval) > 0.6:
            findings.append(self._create_finding(
                title="Excessive Comment Density (>60%)",
                description=f"Comments constitute {int((comment_lines / total_eval)*100)}% of lines. High comment density often points to obsolete or overly complex code.",
                severity=Severity.INFO,
                category=FindingCategory.CODE_SMELL,
                line_number=1,
                recommendation="Replace explanatory comments with self-documenting method and variable names.",
            ))

        # 4. Duplicate code blocks (consecutive repeated logic chunks >= 3 lines)
        cleaned_lines = [l.strip() for l in lines]
        block_size = 3
        seen_chunks: Dict[Tuple[str, ...], int] = {}
        for i in range(len(cleaned_lines) - block_size + 1):
            chunk = tuple(cleaned_lines[i:i + block_size])
            # Ignore chunks of empty or trivial lines
            if all(len(c) > 5 and not c.startswith("#") and not c.startswith("//") for c in chunk):
                if chunk in seen_chunks:
                    orig_line = seen_chunks[chunk]
                    # Only flag if not overlapping
                    if i + 1 > orig_line + block_size:
                        findings.append(self._create_finding(
                            title="Duplicate Code Block Detected",
                            description=(
                                f"Lines {i + 1}-{i + block_size} are identical to lines {orig_line}-{orig_line + block_size - 1}. "
                                "Code duplication increases maintenance overhead and leads to inconsistent bug fixes."
                            ),
                            severity=Severity.LOW,
                            category=FindingCategory.CODE_SMELL,
                            line_number=i + 1,
                            recommendation="Extract duplicate logic into a shared helper function or utility module.",
                        ))
                        break # Report once to avoid cascade
                else:
                    seen_chunks[chunk] = i + 1

        return findings
