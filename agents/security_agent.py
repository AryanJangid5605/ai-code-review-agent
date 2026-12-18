"""
Security Analysis Agent for AI Code Review & Security Analysis Agent.

Scans for OWASP Top 10 vulnerabilities and standard Common Weakness Enumerations (CWEs)
using comprehensive regex patterns and static rule analysis across Python, Java, and JavaScript.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from models.findings import Finding, Severity, FindingCategory
from agents.base_agent import BaseAgent
from agents.source_evidence import EvidenceIndex

import ast
import re
from submission.python_expressions import expression_fixes
from typing import List, Dict, Any, Tuple, Optional


class SecurityAgent(BaseAgent):
    """
    Agent specializing in security vulnerability scanning across OWASP categories:
    Injection (SQL, Command, XSS), Hardcoded Secrets, Insecure Cryptography,
    Insecure Deserialization, Path Traversal, and Authentication Weaknesses.
    """

    SYSTEM_PROMPT = (
        "You are an Elite Application Security Auditor & Penetration Testing Agent.\n"
        "Your mission is to perform rigorous SAST (Static Application Security Testing) based on the "
        "OWASP Top 10, SANS Top 25, and Common Weakness Enumeration (CWE) standards.\n"
        "Detect vulnerabilities, classify severity accurately, assign CWE and OWASP identifiers, "
        "and provide actionable defensive engineering remediation advice."
    )

    SECURITY_PROMPT_TEMPLATE = (
        "Perform a deep security vulnerability scan on this {language} code:\n\n"
        "```{language}\n"
        "{code}\n"
        "```\n\n"
        "Scan for:\n"
        "1. SQL Injection (CWE-89, OWASP A03:2021)\n"
        "2. Cross-Site Scripting (XSS) (CWE-79, OWASP A03:2021)\n"
        "3. Hardcoded Credentials & Secrets (CWE-798, OWASP A07:2021)\n"
        "4. OS Command Injection (CWE-78, OWASP A03:2021)\n"
        "5. Broken / Risky Cryptography (CWE-327, OWASP A02:2021)\n"
        "6. Insecure Deserialization (CWE-502, OWASP A08:2021)\n"
        "7. Path Traversal (CWE-22, OWASP A01:2021)\n"
        "8. Insecure Authentication & Authorization (CWE-287, OWASP A07:2021)\n"
        "Provide structured findings with exact line numbers, CWE IDs, and exploit scenarios."
    )

    def __init__(self, name: str = "SecurityAgent", description: str = "Scans for OWASP Top 10 vulnerabilities, CWEs, and insecure security patterns."):
        super().__init__(name=name, description=description)
        self.system_prompt = self.SYSTEM_PROMPT
        self.analysis_prompt_template = self.SECURITY_PROMPT_TEMPLATE

    def analyze(self, code: str, language: str, **kwargs) -> List[Finding]:
        """
        Scan source text for patterns mapped to OWASP risk categories.

        Args:
            code (str): Source code string.
            language (str): Language identifier.
            **kwargs: Extra parameters.

        Returns:
            List[Finding]: List of security findings.
        """
        findings: List[Finding] = []
        lang_lower = (language or "python").strip().lower()

        evidence = EvidenceIndex(code)
        sqlite_lines = set()
        pickle_lines = set()
        if lang_lower == "python" and any(name in code for name in ("hmac", "sqlite3", "pickle")):
            try:
                fixes = expression_fixes(ast.parse(code))
            except (SyntaxError, ValueError, RecursionError):
                fixes = []
            for fix in fixes:
                if fix.rule == "sqlite":
                    sqlite_lines.update((fix.node.lineno, fix.node.args[0].lineno))
                    finding = self._create_finding(
                        title="SQL Injection via Python f-string",
                        description="This SQLite call mixes values into the SQL text.",
                        severity=Severity.CRITICAL,
                        category=FindingCategory.SECURITY_VULNERABILITY,
                        line_number=fix.node.lineno, cwe_id="CWE-89",
                        owasp_category="A03:2021-Injection",
                        recommendation="Bind values separately using SQLite ? placeholders.",
                        fix_snippet=fix.replacement, source_specific_fix=True,
                    )
                    findings.append(evidence.attach(finding, "SEC-SQL-002", evidence.node_span(fix.node.args[0])))
                elif fix.rule == "pickle":
                    pickle_lines.add(fix.node.value.lineno)
                    finding = self._create_finding(
                        title="Insecure Deserialization via Python pickle",
                        description="The response header selects a pickle decoder for external data.",
                        severity=Severity.CRITICAL,
                        category=FindingCategory.SECURITY_VULNERABILITY,
                        line_number=fix.node.value.lineno, cwe_id="CWE-502",
                        owasp_category="A08:2021-Software and Data Integrity Failures",
                        recommendation="Reject pickle responses and have the sender provide JSON.",
                        fix_snippet=f"if {fix.guard[1]}:\n    {fix.replacement}", source_specific_fix=True,
                    )
                    findings.append(evidence.attach(finding, "SEC-DESER-001", evidence.node_span(fix.node.value)))
                elif fix.rule == "hmac":
                    finding = self._create_finding(
                        title="HMAC signature compared with ordinary equality",
                        description="Ordinary equality can reveal timing information during signature verification.",
                        severity=Severity.MEDIUM,
                        category=FindingCategory.SECURITY_VULNERABILITY,
                        line_number=fix.node.lineno, cwe_id="CWE-208",
                        owasp_category="A07:2021-Identification and Authentication Failures",
                        recommendation="Validate the supplied signature format and compare with hmac.compare_digest.",
                        fix_snippet=("import hmac as _review_hmac\n" if fix.needs_import else "") + fix.replacement,
                    )
                    findings.append(evidence.attach(finding, "SEC-AUTH-006", evidence.node_span(fix.node)))
        findings.extend(self._check_sql_injection(evidence, lang_lower, sqlite_lines))
        findings.extend(self._check_xss(evidence, lang_lower))
        findings.extend(self._check_hardcoded_secrets(evidence, lang_lower))
        findings.extend(self._check_command_injection(evidence, lang_lower))
        findings.extend(self._check_insecure_crypto(evidence, lang_lower))
        findings.extend(self._check_insecure_deserialization(evidence, lang_lower, pickle_lines))
        findings.extend(self._check_path_traversal(evidence, lang_lower))
        findings.extend(self._check_insecure_auth(evidence, lang_lower))
        findings.extend(self._check_csrf_configuration(evidence, lang_lower))

        evidence.finish()
        return findings

    def _scan_patterns(self, evidence, patterns, cwe, owasp, example, skip_lines=()):
        findings = []
        seen_lines = set(skip_lines)
        for rule_id, regex, title, desc, severity, recommendation in patterns:
            for match in regex.finditer(evidence.source):
                span = evidence.match_span(match, rule_id)
                line, _ = evidence.position(match.start())
                if line in seen_lines:
                    continue
                seen_lines.add(line)
                finding = self._create_finding(
                    title=title, description=f"{desc} (Line {line})", severity=severity,
                    category=FindingCategory.SECURITY_VULNERABILITY, line_number=line,
                    cwe_id=cwe, owasp_category=owasp, recommendation=recommendation,
                    fix_snippet=example,
                )
                prefix = evidence.source[match.start():span[0]]
                findings.append(evidence.attach(finding, rule_id, span, prefix))
        return findings

    def _check_csrf_configuration(self, evidence: EvidenceIndex, language: str) -> List[Finding]:
        """Flag explicit CSRF protection opt-outs in common web frameworks."""
        patterns = {
            "python": r"(?m)^[^\S\r\n]*@(?:django\.views\.decorators\.csrf\.)?csrf_exempt\b|\bWTF_CSRF_ENABLED\s*=\s*False\b",
            "java": r"\.csrf\s*\(\s*(?:\)\s*\.\s*disable\s*\(|[\w.]+\s*::\s*disable\b|\w+\s*->\s*\w+\.disable\s*\()",
        }
        pattern = patterns.get(language)
        if pattern is None:
            return []
        return [
            evidence.attach(self._create_finding(
                title="CSRF Protection Disabled",
                description="This configuration opts out of framework CSRF protection. "
                "Check whether the affected endpoint uses browser credentials and changes state.",
                severity=Severity.HIGH,
                category=FindingCategory.SECURITY_VULNERABILITY,
                line_number=evidence.position(match.start())[0],
                cwe_id="CWE-352",
                owasp_category="A01:2021-Broken Access Control",
                recommendation="Keep framework CSRF protection enabled for browser-authenticated "
                "state changes and require a valid CSRF token.",
            ), "SEC-CSRF-001", match.span())
            for match in re.finditer(pattern, evidence.source)
        ]

    def _check_sql_injection(self, evidence: EvidenceIndex, language: str, sqlite_lines=()) -> List[Finding]:
        """
        Detects SQL Injection (CWE-89, OWASP A03:2021-Injection).
        Checks string concatenation, f-strings, format strings, and unparameterized queries.
        """
        patterns = [
            # Pattern 1: Dynamic string concatenation in SQL statement
            (
                "SEC-SQL-001",
                re.compile(r'(?i)\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE|UNION\s+SELECT)\b[^\n\'\"]*[\'\"]\s*\+\s*[\w\.\(\)\[\]]+'),
                "SQL Injection via String Concatenation",
                "Direct string concatenation detected in SQL statement. Dynamic values must never be directly concatenated into database queries.",
                Severity.CRITICAL,
                "Use parameterized queries / prepared statements (e.g. cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)))"
            ),
            # Pattern 2: Python f-string with SQL queries
            (
                "SEC-SQL-002",
                re.compile(
                    r"""(?i)\bf(?P<quote>['"])(?:(?!(?P=quote))[^\n])*?"""
                    r"""\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b"""
                    r"""(?:(?!(?P=quote))[^\n])*?\{[^}\n]+\}"""
                ),
                "SQL Injection via Python f-string",
                "Interpolating variables via f-strings inside SQL query strings bypasses database escaping and enables arbitrary SQL injection.",
                Severity.CRITICAL,
                "Replace f-string SQL query with parameterized placeholder syntax (?, %s, or named bindings :param)."
            ),
            # Pattern 3: Python %-formatted SQL query
            (
                "SEC-SQL-003",
                re.compile(r'(?i)[\'\"][^\n\'\"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^\n\'\"]*%s[^\n\'\"]*[\'\"]\s*%\s*[\w\.\(\)\[\],\s]+'),
                "SQL Injection via %-Operator Formatting",
                "String formatting using '%' operator detected on SQL statement before execution.",
                Severity.CRITICAL,
                "Pass parameters as a tuple directly into cursor.execute(query, params) instead of using python's % operator."
            ),
            # Pattern 4: str.format() used with SQL
            (
                "SEC-SQL-004",
                re.compile(r'(?i)[\'\"][^\n\'\"]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^\n\'\"]*\{[0-9a-zA-Z_]*\}[^\n\'\"]*[\'\"]\s*\.format\('),
                "SQL Injection via str.format()",
                "str.format() used to construct dynamic SQL queries, rendering application vulnerable to SQL injection attacks.",
                Severity.CRITICAL,
                "Use native ORM query builders or parameterized queries instead of string template substitution."
            ),
            # Pattern 5: Java JDBC / Hibernate / JPA string concatenation
            (
                "SEC-SQL-005",
                re.compile(r'(?i)(?:executeQuery|executeUpdate|createNativeQuery)\s*\(\s*[\'"][^\n\'\"]*[\'"]\s*\+'),
                "SQL Injection in Java Database Execution",
                "Java SQL execution method invoked with concatenated query string. Potential CWE-89 vulnerability.",
                Severity.CRITICAL,
                "Use java.sql.PreparedStatement with '?' placeholders and call setter methods (setInt, setString)."
            ),
            # Pattern 6: Raw query execution with direct variable interpolation
            (
                "SEC-SQL-006",
                re.compile(r'(?i)\.(?:execute|raw)\s*\(\s*(?:f[\'"]|[\'"][^\n\'\"]*[\'"]\s*\+|["\'][^"\']*?%s["\']\s*%)'),
                "Raw Database Execution with Dynamic String",
                "Database execution method called with unparameterized dynamic string.",
                Severity.CRITICAL,
                "Ensure parameters are passed separately from query string using standard DB-API parameterization."
            )
        ]

        return self._scan_patterns(
            evidence, patterns, "CWE-89", "A03:2021-Injection",
            "# Parameterized query example:\ncursor.execute('SELECT * FROM tbl WHERE id = %s', (record_id,))", sqlite_lines,
        )

    def _check_xss(self, evidence: EvidenceIndex, language: str) -> List[Finding]:
        """
        Detects Cross-Site Scripting (XSS) (CWE-79, OWASP A03:2021-Injection).
        Checks innerHTML, document.write, unsafe template rendering, and mark_safe.
        """
        patterns = [
            # Pattern 1: JavaScript innerHTML/outerHTML direct assignment
            (
                "SEC-XSS-001",
                re.compile(r'\.(?:innerHTML|outerHTML)\s*=\s*(?![\'"]<[^\n>]*>[\'"]\s*;?$)[\w\.\$\(\)\[\]\+\s]+'),
                "DOM XSS via innerHTML Assignment",
                "Assigning unsanitized input to innerHTML/outerHTML leads to Client-Side Cross-Site Scripting (DOM XSS).",
                Severity.HIGH,
                "Use element.textContent or element.innerText instead, or sanitize through DOMPurify.sanitize()."
            ),
            # Pattern 2: document.write / document.writeln
            (
                "SEC-XSS-002",
                re.compile(r'\bdocument\.(?:write|writeln)\s*\('),
                "DOM XSS via document.write",
                "document.write() dynamically injects raw content into the DOM and is prone to Cross-Site Scripting.",
                Severity.HIGH,
                "Avoid document.write(). Use safe DOM manipulation APIs like createElement() and appendChild()."
            ),
            # Pattern 3: React dangerouslySetInnerHTML
            (
                "SEC-XSS-003",
                re.compile(r'dangerouslySetInnerHTML\s*=\s*\{\s*__html\s*:'),
                "React XSS via dangerouslySetInnerHTML",
                "dangerouslySetInnerHTML directly bypasses React's built-in XSS protection.",
                Severity.HIGH,
                "Sanitize untrusted HTML using DOMPurify before setting __html, or render standard JSX elements."
            ),
            # Pattern 4: Django mark_safe with variable
            (
                "SEC-XSS-004",
                re.compile(r'\bmark_safe\s*\(\s*(?:f[\'"]|.*?\+|.*%\s*|[\w\.\(\)\[\]]+)'),
                "Django Server-Side XSS via mark_safe",
                "mark_safe() marks string as safe for rendering without escaping. Applying it to dynamic variables causes XSS.",
                Severity.HIGH,
                "Use format_html() with properly escaped arguments instead of mark_safe() with dynamic input."
            ),
            # Pattern 5: Flask render_template_string with dynamic format/f-string
            (
                "SEC-XSS-005",
                re.compile(r'\brender_template_string\s*\(\s*(?:f[\'"]|.*?\+|.*%\s*|[\w\.\(\)]+)'),
                "Server-Side Template Injection (SSTI / XSS) in Flask",
                "render_template_string() evaluated on dynamic string enables Server-Side Template Injection and XSS.",
                Severity.CRITICAL,
                "Store templates in separate static files and use render_template() with context variables."
            ),
            # Pattern 6: Java Servlet raw response write from request parameter
            (
                "SEC-XSS-006",
                re.compile(r'response\.getWriter\(\)\.(?:print|write|println)\s*\(\s*(?:request\.getParameter|.*?\+)'),
                "Reflected XSS in Java Servlet",
                "Writing unsanitized HttpServletRequest parameter directly to response writer enables Reflected XSS.",
                Severity.HIGH,
                "HTML-encode output using OWASP Java HTML Sanitizer or ESAPI encoder before writing to response."
            )
        ]

        return self._scan_patterns(
            evidence, patterns, "CWE-79", "A03:2021-Injection",
            "// Safe alternative:\nelement.textContent = userContent;",
        )

    def _check_hardcoded_secrets(self, evidence: EvidenceIndex, language: str) -> List[Finding]:
        """
        Detects Hardcoded Secrets & Credentials (CWE-798, OWASP A07:2021).
        Checks password literals, API keys, AWS tokens, private keys, and third-party tokens.
        """
        patterns = [
            # Pattern 1: Hardcoded passwords in variable assignments
            (
                "SEC-CRED-001",
                re.compile(r"""(?i)\b(?:password|passwd|pwd|db_pass|user_password|admin_password)\s*=\s*(?P<literal>(?P<quote>['"])[^'"\n]{4,}(?P=quote))"""),
                "Hardcoded Password in Source Code",
                "Password literal hardcoded in source file. Exposed credentials in source repositories facilitate unauthorized access.",
                Severity.CRITICAL,
                "Store passwords in environment variables (os.environ.get('DB_PASSWORD')) or secret management vaults (Vault, AWS Secrets Manager)."
            ),
            # Pattern 2: Hardcoded API keys and tokens
            (
                "SEC-CRED-002",
                re.compile(r'(?i)\b(?:api_key|apikey|secret_key|api_secret|access_token|auth_token|client_secret)\s*=\s*(?P<literal>[\'"][a-zA-Z0-9_\-\.\/+=]{8,}[\'"])'),
                "Hardcoded API Key / Authentication Token",
                "API key or secret token literal detected in code. Anyone with access to the source code can authenticate as the application.",
                Severity.CRITICAL,
                "Load API keys from environment variables or a configuration secret service at runtime."
            ),
            # Pattern 3: AWS Access Key ID
            (
                "SEC-CRED-003",
                re.compile(r'\b(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b'),
                "Exposed AWS Access Key ID",
                "Standard AWS Access Key ID pattern found in source code. This key can be harvested by scanners within minutes of commit.",
                Severity.CRITICAL,
                "Revoke and rotate this AWS IAM key immediately. Use IAM Roles (e.g., Instance Profiles, ECS Task Roles) instead of long-lived keys."
            ),
            # Pattern 4: AWS Secret Access Key assignment
            (
                "SEC-CRED-004",
                re.compile(r'(?i)\b(?:aws_secret_access_key|secret_access_key)\s*=\s*(?P<literal>[\'"][A-Za-z0-9/+=]{40}[\'"])'),
                "Exposed AWS Secret Access Key",
                "High-entropy AWS Secret Access Key literal detected in code.",
                Severity.CRITICAL,
                "Revoke and rotate credentials immediately in AWS IAM console. Utilize AWS SDK default credential provider chain."
            ),
            # Pattern 5: Private Key headers
            (
                "SEC-CRED-005",
                re.compile(r'-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP)?\s*PRIVATE KEY-----'),
                "Embedded Private Cryptographic Key",
                "Asymmetric private key certificate block embedded directly in source code.",
                Severity.CRITICAL,
                "Store private keys in a secure secrets manager or PKCS#11 HSM, not in application source files."
            ),
            # Pattern 6: Third-party API tokens (GitHub, Slack, Stripe)
            (
                "SEC-CRED-006",
                re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}\b|\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,32}\b|\bsk_live_[0-9a-zA-Z]{24,}\b'),
                "Exposed Third-Party Service Token (GitHub/Slack/Stripe)",
                "Live third-party API token or OAuth token detected in plain text.",
                Severity.CRITICAL,
                "Revoke token immediately in vendor dashboard and load via secure configuration management."
            )
        ]

        return self._scan_patterns(
            evidence, patterns, "CWE-798", "A07:2021-Identification and Authentication Failures",
            "import os\nAPI_KEY = os.environ.get('SERVICE_API_KEY')",
        )

    def _check_command_injection(self, evidence: EvidenceIndex, language: str) -> List[Finding]:
        """
        Detects OS Command Injection (CWE-78, OWASP A03:2021-Injection).
        Checks os.system, subprocess with shell=True, Runtime.exec, and child_process.
        """
        patterns = [
            # Pattern 1: Python os.system() or os.popen() with dynamic expressions
            (
                "SEC-CMD-001",
                re.compile(r'\bos\.(?:system|popen)\s*\(\s*(?:f[\'"]|.*?\+|.*%\s*|[\w\.\(\)\[\]]+)'),
                "Command Injection via os.system / os.popen",
                "Calling os.system() or os.popen() executes a system shell. Using variable arguments permits arbitrary shell command chaining.",
                Severity.CRITICAL,
                "Replace os.system with subprocess.run(args_list, shell=False) without invoking a shell interpreter."
            ),
            # Pattern 2: Python subprocess with shell=True
            (
                "SEC-CMD-002",
                re.compile(r'subprocess\.(?:Popen|call|run|check_output|check_call)\s*\([^)]*shell\s*=\s*True'),
                "Subprocess Invocation with shell=True",
                "Executing subprocess commands with shell=True enables shell meta-character injection (; && | ` $).",
                Severity.CRITICAL,
                "Set shell=False and pass command and arguments as a validated list of strings (e.g. ['ls', '-l', path])."
            ),
            # Pattern 3: Java Runtime.getRuntime().exec string concatenation
            (
                "SEC-CMD-003",
                re.compile(r'Runtime\.getRuntime\(\)\.exec\s*\(\s*[\'"][^\n\'\"]*[\'"]\s*\+'),
                "OS Command Injection in Java Runtime.exec",
                "Runtime.getRuntime().exec() with dynamic concatenated parameters permits execution of untrusted commands.",
                Severity.CRITICAL,
                "Use ProcessBuilder with a List<String> of discrete command arguments and avoid invoking /bin/sh or cmd.exe."
            ),
            # Pattern 4: Java ProcessBuilder executing shell with dynamic command
            (
                "SEC-CMD-004",
                re.compile(r'new\s+ProcessBuilder\s*\(\s*(?:new\s+String\[\]\s*\{)?\s*[\'"](?:/bin/sh|/bin/bash|cmd(?:\.exe)?|powershell)[\'"]\s*,\s*[\'"](?:-c|/c)[\'"]\s*,\s*[\w\.\(\)\+]+'),
                "Shell Command Injection via Java ProcessBuilder",
                "Spawning a shell interpreter with dynamic command string defeats ProcessBuilder's safety guarantees.",
                Severity.CRITICAL,
                "Invoke executable binaries directly with discrete arguments rather than delegating to a shell interpreter."
            ),
            # Pattern 5: Node.js child_process.exec with template literals or concatenation
            (
                "SEC-CMD-005",
                re.compile(r'(?:\bchild_process\b|\bexec\b|\bexecSync\b)\s*\(\s*(?:`[^`]*\$\{[^}]+\}[^`]*`|[\'"][^\n\'"]*[\'"]\s*\+)'),
                "Node.js Command Injection in child_process.exec",
                "child_process.exec executes string through a system shell. Dynamic interpolation causes remote code execution.",
                Severity.CRITICAL,
                "Use child_process.execFile() or child_process.spawn() with argument array."
            )
        ]

        return self._scan_patterns(
            evidence, patterns, "CWE-78", "A03:2021-Injection",
            "# Safe command execution:\nimport subprocess\nsubprocess.run(['command', arg1, arg2], check=True, shell=False)",
        )

    def _check_insecure_crypto(self, evidence: EvidenceIndex, language: str) -> List[Finding]:
        """
        Detects Cryptographic Failures (CWE-327, OWASP A02:2021).
        Checks MD5, SHA1 for passwords/signatures, DES/3DES/RC4, ECB mode, and insecure PRNGs.
        """
        patterns = [
            # Pattern 1: Insecure MD5 hashing
            (
                "SEC-CRYPTO-001",
                re.compile(r'(?i)(?:hashlib\.md5\s*\(|MessageDigest\.getInstance\s*\(\s*[\'"]MD5[\'"]\)|CryptoJS\.MD5\s*\()'),
                "Weak Cryptographic Hash Algorithm: MD5",
                "MD5 is cryptographically broken and vulnerable to collision and preimage attacks. It must not be used for security or integrity checks.",
                Severity.HIGH,
                "Use modern secure hash algorithms such as SHA-256 (hashlib.sha256()) or BLAKE2."
            ),
            # Pattern 2: Insecure SHA-1 hashing
            (
                "SEC-CRYPTO-002",
                re.compile(r'(?i)(?:hashlib\.sha1\s*\(|MessageDigest\.getInstance\s*\(\s*[\'"]SHA-?1[\'"]\)|CryptoJS\.SHA1\s*\()'),
                "Weak Cryptographic Hash Algorithm: SHA-1",
                "SHA-1 has proven theoretical and practical collision vulnerabilities.",
                Severity.HIGH,
                "Upgrade to SHA-256, SHA-512, or SHA-3 for hashing, or Argon2id/bcrypt for password storage."
            ),
            # Pattern 3: Broken symmetric ciphers (DES, 3DES, RC4, Blowfish)
            (
                "SEC-CRYPTO-003",
                re.compile(r'(?i)(?:Cipher\.getInstance\s*\(\s*[\'"](?:DES|DESede|RC4|Blowfish)[\'"]|from\s+Crypto\.Cipher\s+import\s+(?:DES|ARC4)|new\s+DESKeySpec)'),
                "Deprecated/Broken Symmetric Cipher (DES/RC4)",
                "Legacy encryption algorithms like DES and RC4 have insufficient key space or known mathematical biases.",
                Severity.HIGH,
                "Migrate to AES-GCM (Galois/Counter Mode) with 256-bit keys for authenticated symmetric encryption."
            ),
            # Pattern 4: Insecure Electronic Codebook (ECB) cipher mode
            (
                "SEC-CRYPTO-004",
                re.compile(r'(?i)(?:AES/ECB/|MODE_ECB|Cipher\.getInstance\s*\(\s*[\'"][^/]+/ECB/)'),
                "Insecure Cipher Mode: ECB (Electronic Codebook)",
                "ECB mode encrypts identical plaintext blocks into identical ciphertext blocks, preserving data patterns.",
                Severity.HIGH,
                "Use authenticated cipher modes such as GCM (Galois/Counter Mode) or CTR with HMAC."
            ),
            # Pattern 5: Insecure PRNG used for security-critical values
            (
                "SEC-CRYPTO-005",
                re.compile(r'(?i)(?:import\s+random\b|random\.(?:randint|choice|random|randrange)\s*\(.*(?:password|token|key|secret|auth|nonce|salt|pin|otp))|new\s+java\.util\.Random\s*\(\)'),
                "Cryptographically Insecure Pseudo-Random Number Generator",
                "Standard pseudo-random generators (Python 'random', Java 'java.util.Random') use Mersenne Twister or LCGs which are deterministic and predictable.",
                Severity.HIGH,
                "Use cryptographically secure PRNG: 'secrets' module in Python (secrets.token_hex()), or java.security.SecureRandom in Java."
            )
        ]

        return self._scan_patterns(
            evidence, patterns, "CWE-327", "A02:2021-Cryptographic Failures",
            "# Cryptographically secure token:\nimport secrets\ntoken = secrets.token_urlsafe(32)",
        )

    def _check_insecure_deserialization(self, evidence: EvidenceIndex, language: str, pickle_lines=()) -> List[Finding]:
        """
        Detects Insecure Deserialization (CWE-502, OWASP A08:2021).
        Checks pickle, yaml without SafeLoader, marshal, and Java ObjectInputStream.
        """
        patterns = [
            # Pattern 1: Python pickle / cPickle loading
            (
                "SEC-DESER-001",
                re.compile(r'\b(?:pickle|_pickle|cPickle)\.(?:loads?|Unpickler)\s*\('),
                "Insecure Deserialization via Python pickle",
                "Unpickling untrusted data leads to arbitrary Remote Code Execution (RCE) via __reduce__ magic method.",
                Severity.CRITICAL,
                "Never deserialize untrusted payloads with pickle. Use safe serialization formats like JSON, Protocol Buffers, or MessagePack."
            ),
            # Pattern 2: PyYAML yaml.load without SafeLoader
            (
                "SEC-DESER-002",
                re.compile(r'\byaml\.(?:load|load_all)\s*\((?!.*Loader\s*=\s*(?:yaml\.)?SafeLoader)'),
                "Unsafe YAML Deserialization",
                "Calling yaml.load() without SafeLoader allows arbitrary Python class instantiation and code execution.",
                Severity.CRITICAL,
                "Use yaml.safe_load(data) or pass Loader=yaml.SafeLoader explicitly."
            ),
            # Pattern 3: Python marshal or shelve loading
            (
                "SEC-DESER-003",
                re.compile(r'\b(?:marshal\.loads?|shelve\.open)\s*\('),
                "Unsafe Object Deserialization (marshal / shelve)",
                "marshal and shelve modules are not secured against malicious input.",
                Severity.HIGH,
                "Use json.loads() or schema-validated data formats for data interchange."
            ),
            # Pattern 4: Java ObjectInputStream.readObject
            (
                "SEC-DESER-004",
                re.compile(r'new\s+ObjectInputStream\s*\(.*?\)\.readObject\s*\(|\.readObject\s*\(\)'),
                "Insecure Java Deserialization (ObjectInputStream)",
                "Java native deserialization allows attackers to construct gadget chains (e.g. Apache Commons Collections) resulting in RCE.",
                Severity.CRITICAL,
                "Implement ObjectInputFilter (JEP 290) allowlisting or switch to JSON (Jackson/Gson) with type verification."
            ),
            # Pattern 5: Java XMLDecoder deserialization
            (
                "SEC-DESER-005",
                re.compile(r'new\s+java\.beans\.XMLDecoder\s*\('),
                "Insecure Deserialization via java.beans.XMLDecoder",
                "XMLDecoder instantiates arbitrary Java objects and can execute arbitrary runtime commands from XML.",
                Severity.CRITICAL,
                "Avoid XMLDecoder. Use a secure XML parser with entity expansion disabled, or standard JSON."
            )
        ]

        return self._scan_patterns(
            evidence, patterns, "CWE-502", "A08:2021-Software and Data Integrity Failures",
            "# Safe deserialization with JSON:\nimport json\ndata = json.loads(payload)", pickle_lines,
        )

    def _check_path_traversal(self, evidence: EvidenceIndex, language: str) -> List[Finding]:
        """
        Detects Path Traversal vulnerabilities (CWE-22, OWASP A01:2021).
        Checks file open with user inputs, missing path canonicalization, and unsafe send_file.
        """
        patterns = [
            # Pattern 1: Python open() with concatenated/formatted variable
            (
                "SEC-PATH-001",
                re.compile(r'\bopen\s*\(\s*(?:f[\'"][^\n\'"]*\{[^\}]+\}|.*?\+\s*[\w\.\(\)\[\]]+|.*%\s*[\w\.\(\)\[\]]+)'),
                "Path Traversal in File Open Operation",
                "Dynamic path constructed via string concatenation in open(). An attacker using '../' can access arbitrary filesystem files.",
                Severity.HIGH,
                "Validate paths using os.path.abspath() and verify that the target directory starts with the intended base directory (os.path.commonpath)."
            ),
            # Pattern 2: Flask send_file / send_from_directory without secure filename
            (
                "SEC-PATH-002",
                re.compile(r'\b(?:send_file|send_from_directory)\s*\(\s*(?:request\.|f[\'"]|.*?\+\s*|.*%\s*)'),
                "Arbitrary File Download via Unvalidated Path",
                "Passing unvalidated user path to file sending utilities exposes sensitive system and application files.",
                Severity.HIGH,
                "Sanitize user supplied filenames with werkzeug.utils.secure_filename() and serve from fixed directory."
            ),
            # Pattern 3: Unsafe path concatenation using os.path.join with user request
            (
                "SEC-PATH-003",
                re.compile(r'(?:os\.path\.join|path\.join)\s*\([^)]*(?:request\.(?:args|form|GET|POST|values)|req\.(?:query|params|body))'),
                "Unsafe Path Construction from Request Parameters",
                "In os.path.join(), if a component is an absolute path (or '../'), previous components are discarded, causing path traversal.",
                Severity.HIGH,
                "Ensure filenames contain no directory separators or path traversal sequences before joining."
            ),
            # Pattern 4: Java FileInputStream / File creation with request parameter
            (
                "SEC-PATH-004",
                re.compile(r'new\s+(?:File|FileInputStream|FileReader|FileOutputStream)\s*\(\s*(?:request\.getParameter|.*?\+)'),
                "Java Path Traversal in File Handling",
                "Constructing java.io.File directly from request parameters allows directory traversal attacks.",
                Severity.HIGH,
                "Canonicalize with file.getCanonicalPath() and confirm it starts with the authorized base directory."
            ),
            # Pattern 5: Node.js fs.readFile / res.sendFile with request inputs
            (
                "SEC-PATH-005",
                re.compile(r'(?:fs\.readFile|fs\.readFileSync|res\.sendFile)\s*\(\s*(?:req\.(?:query|params|body)|.*?path\.join\([^)]*req\.)'),
                "Node.js Path Traversal in File Access",
                "Direct file access using request parameters without path validation permits reading arbitrary files.",
                Severity.HIGH,
                "Use path.resolve() and verify the result resides within the target directory."
            )
        ]

        return self._scan_patterns(
            evidence, patterns, "CWE-22", "A01:2021-Broken Access Control",
            "# Canonical path validation:\nreal_path = os.path.realpath(user_path)\nif not real_path.startswith(BASE_DIR):\n    raise PermissionError('Access denied')",
        )

    def _check_insecure_auth(self, evidence: EvidenceIndex, language: str) -> List[Finding]:
        """
        Detects Insecure Authentication & Authorization (CWE-287/CWE-306, OWASP A07:2021).
        Checks hardcoded credential comparisons, SSL verification disabling, and JWT flaws.
        """
        patterns = [
            # Pattern 1: Hardcoded password / credential equality check
            (
                "SEC-AUTH-001",
                re.compile(r'(?i)\bif\s+(?:password|user_pass|pwd|token|auth_token)\s*==\s*(?P<literal>[\'"][^\'\"\n]+[\'"])'),
                "Hardcoded Authentication Credential Comparison",
                "Hardcoded password or authorization token in conditional check. Bypasses proper hash comparison.",
                Severity.CRITICAL,
                "Verify passwords against securely salted hashes using bcrypt.checkpw() or argon2.verify()."
            ),
            # Pattern 2: Disabling TLS / SSL certificate verification
            (
                "SEC-AUTH-002",
                re.compile(r'(?i)\b(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|TrustAllCerts|new\s+NullHostnameVerifier)'),
                "Disabled TLS/SSL Certificate Verification (Man-in-the-Middle)",
                "Disabling SSL/TLS verification allows attackers to intercept and tamper with encrypted traffic (MitM attack).",
                Severity.HIGH,
                "Always enforce TLS certificate validation. Ensure verify=True and install trusted root certificates."
            ),
            # Pattern 3: JWT none algorithm or disabled signature check
            (
                "SEC-AUTH-003",
                re.compile(r'(?i)(?:jwt\.decode\([^)]*verify\s*=\s*False|jwt\.decode\([^)]*options\s*=\s*\{[\'"]verify_signature[\'"]:\s*False\}|[\'"]alg[\'"]\s*:\s*[\'"]none[\'"])'),
                "Insecure JWT Verification / 'none' Algorithm Allowed",
                "Disabling JWT signature verification or allowing 'none' algorithm allows attackers to forge authentication tokens.",
                Severity.CRITICAL,
                "Enforce signature verification and specify expected cryptographic algorithms: algorithms=['HS256'] or ['RS256']."
            ),
            # Pattern 4: Empty / default password configuration
            (
                "SEC-AUTH-004",
                re.compile(r'(?i)\b(?:password\s*=\s*[\'"][\'"]|allow_empty_passwords\s*=\s*True|default_password\s*=\s*(?P<literal>[\'"][^\'\"\n]*[\'"]))'),
                "Blank or Default Password Configuration",
                "Permitting empty or trivial default passwords leaves authentication vulnerable to automated brute-force.",
                Severity.HIGH,
                "Enforce strong password complexity requirements and disallow blank credentials."
            ),
            # Pattern 5: Sensitive admin endpoint missing authentication decorator
            (
                "SEC-AUTH-005",
                re.compile(r'(?i)@app\.route\([^\)]*(?:/admin|/delete|/user|/manage|/secret)[^\)]*\)\s*\n\s*def\s+([a-zA-Z_]\w*)\([^\)]*\):(?!\s*[\n\r]+\s*@(?:login_required|auth|jwt_required|permission_required))'),
                "Sensitive Administrative Endpoint Missing Auth Decorator",
                "Sensitive route definition appears to lack authorization enforcement decorator.",
                Severity.HIGH,
                "Protect sensitive routes with authentication and role-based access control decorators (@login_required, @roles_required)."
            )
        ]

        return self._scan_patterns(
            evidence, patterns, "CWE-287", "A07:2021-Identification and Authentication Failures",
            "# Proper hash verification:\nimport bcrypt\nis_valid = bcrypt.checkpw(entered_pw.encode(), hashed_pw.encode())",
        )
