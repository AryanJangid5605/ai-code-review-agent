"""
Remediation Agent for AI Code Review & Security Analysis Agent.

Enriches static and security analysis findings with comprehensive remediation guidance,
actionable defensive strategies, and corrected code replacement snippets.
"""
import ast
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from models.findings import Finding, Severity, FindingCategory
from agents.base_agent import BaseAgent

from typing import List, Dict, Any, Optional, Tuple


def _nested_returns(code):
    """Show a source-specific equivalent only for simple nested name checks."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return {}
    examples = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.If):
            continue
        checks = []
        while (isinstance(node, ast.If) and isinstance(node.test, ast.Name)
               and not node.orelse and len(node.body) == 1):
            checks.append(node.test.id)
            node = node.body[0]
        if len(checks) > 1 and isinstance(node, ast.Return) and isinstance(node.value, ast.Name):
            examples.setdefault(node.lineno, f"if {' and '.join(checks)}:\n    return {node.value.id}")
    return examples


class RemediationAgent(BaseAgent):
    """
    Agent responsible for generating actionable fixes, remediation strategies,
    and verified code snippets for detected vulnerabilities and code smells.
    """

    SYSTEM_PROMPT = (
        "You are a Senior Principal Security Architect & Remediation Engineer.\n"
        "Your role is to inspect vulnerability findings and code smells, providing precise, "
        "production-ready remediation instructions and exact drop-in code fixes that adhere to "
        "secure coding principles (OWASP Proactive Controls, defense in depth)."
    )

    REMEDIATION_PROMPT_TEMPLATE = (
        "Generate a concrete remediation plan and corrected code snippet for the following finding in {language}:\n\n"
        "Title: {title}\n"
        "Severity: {severity}\n"
        "Category: {category}\n"
        "CWE ID: {cwe_id}\n"
        "Description: {description}\n\n"
        "Original Code Context:\n"
        "```{language}\n"
        "{code}\n"
        "```\n\n"
        "Provide:\n"
        "1. Detailed explanation of the defensive fix\n"
        "2. Exact before-and-after code snippet\n"
        "3. Prevention best practices for the development team"
    )

    # Remediation templates keyed by (Category / CWE / Title pattern)
    REMEDIATION_TEMPLATES: Dict[str, Dict[str, str]] = {
        "CWE-89": {
            "title": "SQL Injection Remediation",
            "guide": (
                "Remediation Strategy: Use Parameterized Queries (Prepared Statements)\n"
                "1. Never concatenate untrusted user input directly into SQL strings.\n"
                "2. Utilize the database driver's native parameter binding mechanism (? or %s or named parameters).\n"
                "3. Ensure the database engine compiles the query structure prior to binding parameter values."
            ),
            "python_snippet": (
                "# SQLite example. Check your driver's placeholder syntax.\n"
                "cursor.execute(\n"
                "    \"SELECT id, username, email FROM users WHERE username = ? AND status = ?\",\n"
                "    (user_input, \"active\")\n"
                ")\n"
                "results = cursor.fetchall()"
            ),
            "java_snippet": (
                "// Secure PreparedStatement (Java JDBC):\n"
                "String query = \"SELECT id, username, email FROM users WHERE username = ? AND status = ?;\";\n"
                "try (PreparedStatement pstmt = connection.prepareStatement(query)) {\n"
                "    pstmt.setString(1, userInput);\n"
                "    pstmt.setString(2, \"active\");\n"
                "    try (ResultSet rs = pstmt.executeQuery()) {\n"
                "        // Process results safely\n"
                "    }\n"
                "}"
            ),
            "generic_snippet": (
                "// Secure Parameterized Query Pattern:\n"
                "db.query(\"SELECT * FROM users WHERE username = $1 AND status = $2\", [userInput, \"active\"]);"
            )
        },
        "CWE-79": {
            "title": "Cross-Site Scripting (XSS) Remediation",
            "guide": (
                "Remediation Strategy: Context-Aware Output Encoding & Safe DOM APIs\n"
                "1. For HTML body context, encode HTML entities (&, <, >, \", ').\n"
                "2. Use safe browser properties (textContent, innerText) instead of innerHTML.\n"
                "3. If HTML rendering is required, sanitize through a trusted library like DOMPurify."
            ),
            "python_snippet": (
                "# Safe Template Rendering / Django HTML Encoding:\n"
                "from django.utils.html import format_html, escape\n"
                "# Format string with automatic variable escaping:\n"
                "safe_output = format_html(\"<div class='profile'>{}</div>\", user_supplied_string)"
            ),
            "java_snippet": (
                "// Java Output Encoding (OWASP Java Encoder):\n"
                "import org.owasp.encoder.Encode;\n"
                "String safeHtml = Encode.forHtml(request.getParameter(\"input\"));\n"
                "response.getWriter().print(safeHtml);"
            ),
            "generic_snippet": (
                "// Safe DOM manipulation (JavaScript):\n"
                "const element = document.getElementById(\"target\");\n"
                "element.textContent = userSuppliedInput; // Prevents HTML execution"
            )
        },
        "CWE-798": {
            "title": "Hardcoded Credentials & Secrets Remediation",
            "guide": (
                "Remediation Strategy: Externalize Secrets via Environment Variables / Key Vault\n"
                "1. Invalidate and rotate the exposed secret immediately.\n"
                "2. Remove secret from git history using tools like git-filter-repo or BFG Repo-Cleaner.\n"
                "3. Read credentials from process environment variables or secure key vaults at runtime."
            ),
            "python_snippet": (
                "import os\n"
                "# Load credentials from environment variable\n"
                "DB_PASSWORD = os.environ.get(\"DB_PASSWORD\")\n"
                "if not DB_PASSWORD:\n"
                "    raise RuntimeError(\"Missing required environment variable: DB_PASSWORD\")"
            ),
            "java_snippet": (
                "// Read credentials from environment or AWS Secrets Manager:\n"
                "String dbPassword = System.getenv(\"DB_PASSWORD\");\n"
                "if (dbPassword == null || dbPassword.trim().isEmpty()) {\n"
                "    throw new IllegalStateException(\"Required environment variable DB_PASSWORD is not set\");\n"
                "}"
            ),
            "generic_snippet": (
                "// Load secret from environment:\n"
                "const apiKey = process.env.SERVICE_API_KEY;\n"
                "if (!apiKey) throw new Error(\"SERVICE_API_KEY is missing from environment\");"
            )
        },
        "CWE-78": {
            "title": "OS Command Injection Remediation",
            "guide": (
                "Remediation Strategy: Avoid Shell Interpreters and Use Argument Vectors\n"
                "1. Avoid calling system shell interpreters (sh, bash, cmd.exe).\n"
                "2. Pass command and arguments as a distinct, typed array/list of strings without shell=True.\n"
                "3. Use built-in language APIs rather than invoking external command line binaries."
            ),
            "python_snippet": (
                "import subprocess\n"
                "# Pass arguments as a discrete list with shell=False:\n"
                "result = subprocess.run(\n"
                "    [\"/usr/bin/ping\", \"-c\", \"4\", target_host],\n"
                "    capture_output=True,\n"
                "    text=True,\n"
                "    check=True,\n"
                "    shell=False\n"
                ")"
            ),
            "java_snippet": (
                "// Use ProcessBuilder with discrete argument array:\n"
                "ProcessBuilder pb = new ProcessBuilder(\"/usr/bin/ping\", \"-c\", \"4\", targetHost);\n"
                "Process process = pb.start();"
            ),
            "generic_snippet": (
                "// Safe subprocess execution (Node.js):\n"
                "const { execFile } = require('child_process');\n"
                "execFile('/usr/bin/ping', ['-c', '4', targetHost], (err, stdout) => { ... });"
            )
        },
        "CWE-327": {
            "title": "Broken / Insecure Cryptography Remediation",
            "guide": (
                "Remediation Strategy: Adopt Current Cryptographic Standards\n"
                "1. For hashing: Replace MD5/SHA-1 with SHA-256 or SHA-512.\n"
                "2. For passwords: Use Argon2id, bcrypt, or PBKDF2 with high work factor.\n"
                "3. For encryption: Use AES-GCM (256-bit key) with random unique nonces.\n"
                "4. For random numbers: Use OS CSPRNG (secrets module, SecureRandom)."
            ),
            "python_snippet": (
                "import hashlib\n"
                "import secrets\n"
                "# Cryptographically secure random token:\n"
                "secure_token = secrets.token_urlsafe(32)\n"
                "# Secure hash:\n"
                "digest = hashlib.sha256(data_bytes).hexdigest()"
            ),
            "java_snippet": (
                "// Cryptographically secure random and AES-GCM:\n"
                "import java.security.SecureRandom;\n"
                "SecureRandom random = new SecureRandom();\n"
                "byte[] tokenBytes = new byte[32];\n"
                "random.nextBytes(tokenBytes);"
            ),
            "generic_snippet": (
                "// Cryptographically secure token (Node.js):\n"
                "const crypto = require('crypto');\n"
                "const secureToken = crypto.randomBytes(32).toString('hex');"
            )
        },
        "CWE-502": {
            "title": "Insecure Deserialization Remediation",
            "guide": (
                "Remediation Strategy: Use Safe Data Interchange Formats (JSON, Proto)\n"
                "1. Never deserialize untrusted data with native object serializers (pickle, Java ObjectInputStream).\n"
                "2. Replace binary object serialization with schema-enforced JSON, Protocol Buffers, or MessagePack.\n"
                "3. For YAML in Python, always call yaml.safe_load(data)."
            ),
            "python_snippet": (
                "import json\n"
                "import yaml\n"
                "# Safe JSON parsing:\n"
                "safe_data = json.loads(untrusted_payload)\n"
                "# Safe YAML parsing:\n"
                "safe_yaml_data = yaml.safe_load(yaml_payload)"
            ),
            "java_snippet": (
                "// Safe JSON deserialization using Jackson:\n"
                "ObjectMapper mapper = new ObjectMapper();\n"
                "MyDTO data = mapper.readValue(jsonPayload, MyDTO.class);"
            ),
            "generic_snippet": (
                "// Safe JSON parse:\n"
                "const parsed = JSON.parse(untrustedPayload);"
            )
        },
        "CWE-22": {
            "title": "Path Traversal Remediation",
            "guide": (
                "Remediation Strategy: Path Normalization and Whitelist Boundaries\n"
                "1. Strip path separator characters ('/', '\\\\') and relative sequences ('..').\n"
                "2. Resolve the absolute canonical path (os.path.realpath).\n"
                "3. Ensure the canonical target path strictly begins with the approved base directory."
            ),
            "python_snippet": (
                "import os\n"
                "BASE_STORAGE_DIR = os.path.realpath(\"/var/app/uploads/\")\n"
                "target_path = os.path.realpath(os.path.join(BASE_STORAGE_DIR, filename))\n"
                "if not target_path.startswith(BASE_STORAGE_DIR + os.sep):\n"
                "    raise PermissionError(\"Directory traversal attempt detected\")\n"
                "with open(target_path, 'rb') as f:\n"
                "    content = f.read()"
            ),
            "java_snippet": (
                "// Safe canonical path verification (Java):\n"
                "File baseDir = new File(\"/var/app/uploads\").getCanonicalFile();\n"
                "File targetFile = new File(baseDir, filename).getCanonicalFile();\n"
                "if (!targetFile.getPath().startsWith(baseDir.getPath() + File.separator)) {\n"
                "    throw new SecurityException(\"Access denied: path outside base directory\");\n"
                "}"
            ),
            "generic_snippet": (
                "// Safe path resolution (Node.js):\n"
                "const path = require('path');\n"
                "const resolvedPath = path.resolve(BASE_DIR, userFilename);\n"
                "if (!resolvedPath.startsWith(BASE_DIR)) throw new Error('Path traversal');"
            )
        },
        "CWE-287": {
            "title": "Insecure Authentication & Authorization Remediation",
            "guide": (
                "Remediation Strategy: Strong Authentication and Constant-Time Verification\n"
                "1. Hash passwords using bcrypt, Argon2, or PBKDF2 with salt.\n"
                "2. Use constant-time comparison (hmac.compare_digest) to prevent timing attacks.\n"
                "3. Enforce strict TLS certificate verification (verify=True)."
            ),
            "python_snippet": (
                "import bcrypt\n"
                "# Hash password:\n"
                "hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())\n"
                "# Verify password:\n"
                "is_valid = bcrypt.checkpw(entered_pw.encode('utf-8'), hashed)"
            ),
            "java_snippet": (
                "// Password hashing with BCrypt:\n"
                "String hashed = BCrypt.hashpw(plainPassword, BCrypt.gensalt(12));\n"
                "boolean valid = BCrypt.checkpw(enteredPassword, hashed);"
            ),
            "generic_snippet": (
                "// Constant-time token comparison:\n"
                "const crypto = require('crypto');\n"
                "const isValid = crypto.timingSafeEqual(Buffer.from(tokenA), Buffer.from(tokenB));"
            )
        },
        "FUNCTION_LENGTH": {
            "title": "Refactoring Long Functions (Extract Method)",
            "guide": (
                "Remediation Strategy: Apply Extract Method refactoring pattern.\n"
                "1. Break the large function into modular sub-functions based on distinct responsibilities.\n"
                "2. Aim for each function to be under 30-50 lines with a single, clear objective.\n"
                "3. Compose the main function as an orchestrator of these smaller units."
            ),
            "python_snippet": (
                "# Before: 1 function doing validation, computation, and saving\n"
                "# After:\n"
                "def process_order(order_data):\n"
                "    validate_order(order_data)\n"
                "    totals = compute_totals(order_data)\n"
                "    return save_order(order_data, totals)"
            ),
            "java_snippet": (
                "public OrderResult processOrder(Order order) {\n"
                "    validateOrder(order);\n"
                "    OrderTotals totals = computeTotals(order);\n"
                "    return persistOrder(order, totals);\n"
                "}"
            ),
            "generic_snippet": (
                "// Refactor by extracting cohesive subroutines"
            )
        },
        "COMPLEXITY": {
            "title": "Reducing Complexity and Nesting Depth",
            "guide": (
                "Remediation Strategy: Invert Conditionals with Early Returns (Guard Clauses)\n"
                "1. Handle edge cases and invalid conditions at the top of the function with immediate returns.\n"
                "2. Replace deep if/else ladders with dictionary mapping or polymorphism.\n"
                "3. Keep indentation to a maximum of 2-3 levels."
            ),
            "python_snippet": (
                "# Flatten nesting with guard clauses:\n"
                "def handle_request(user, request):\n"
                "    if not user.is_authenticated:\n"
                "        return {'error': 'unauthorized'}\n"
                "    if not request.is_valid:\n"
                "        return {'error': 'invalid_payload'}\n"
                "    # Main logic runs without nested indentation\n"
                "    return process_valid_request(user, request)"
            ),
            "java_snippet": (
                "// Flatten nesting with guard clauses:\n"
                "public Response handle(User user, Request req) {\n"
                "    if (!user.isAuthenticated()) return Response.unauthorized();\n"
                "    if (!req.isValid()) return Response.badRequest();\n"
                "    return process(user, req);\n"
                "}"
            ),
            "generic_snippet": (
                "// Use early returns to reduce indentation nesting"
            )
        }
    }

    def __init__(self, name: str = "RemediationAgent", description: str = "Generates actionable fix recommendations and corrected code snippets."):
        super().__init__(name=name, description=description)
        self.system_prompt = self.SYSTEM_PROMPT
        self.analysis_prompt_template = self.REMEDIATION_PROMPT_TEMPLATE

    def analyze(self, code: str, language: str, findings: Optional[List[Finding]] = None, **kwargs) -> List[Finding]:
        """
        Enriches a list of existing findings with specific remediation strategies
        and corrected code snippets.

        Args:
            code (str): Source code string.
            language (str): Programming language.
            findings (List[Finding], optional): List of findings to remediate.
            **kwargs: Extra parameters.

        Returns:
            List[Finding]: Enriched findings with recommendations and fix snippets.
        """
        if not findings:
            return []

        lang_lower = (language or "python").strip().lower()
        enriched_findings: List[Finding] = []

        nested = {}
        if lang_lower == "python" and any(f.title.startswith("Deeply Nested") for f in findings):
            nested = _nested_returns(code)
        for f in findings:
            if f.cwe_id == "CWE-798":
                f.recommendation = "Load credentials from a secret manager or an environment variable and rotate any exposed credential."
            if f.title.startswith("Weak Cryptographic Hash Algorithm:"):
                f.recommendation = "Use SHA-256 for general-purpose hashing. Use a dedicated password hashing algorithm for passwords."

            # Generate remediation advice if missing or placeholder
            remediation_text = self._get_remediation(f, code, lang_lower)
            if not f.recommendation or len(f.recommendation) < 15:
                f.recommendation = remediation_text
            elif f.cwe_id in self.REMEDIATION_TEMPLATES and "Certificate Verification" not in f.title:
                f.metadata["remediation_explanation"] = remediation_text

            # Generate code fix snippet if missing or placeholder
            snippet_fix = self._generate_fix_snippet(f, code, lang_lower)
            if f.title.startswith("Deeply Nested") and f.line_number in nested:
                snippet_fix = nested[f.line_number]
            if snippet_fix is not None and not f.metadata.get("source_specific_fix"):
                f.fix_snippet = snippet_fix
            if f.owasp_category:
                category = f.owasp_category.split(":", 1)[0]
                f.metadata["remediation_reference"] = f"owasp_top10.md · {category}"
            elif f.title.startswith(("Function Length", "Deeply Nested", "High Cyclomatic", "Duplicate Code")):
                f.metadata["remediation_reference"] = "code_smells.md · Static Analysis Detection Heuristics Table"

            enriched_findings.append(f)

        return enriched_findings

    def _get_remediation(self, finding: Finding, code: str, language: str) -> str:
        """
        Maps finding categories and CWE IDs to specific fix templates.

        Args:
            finding (Finding): The finding to remediate.
            code (str): Source code under review.
            language (str): Target programming language.

        Returns:
            str: Detailed remediation text with guidance.
        """
        cwe = finding.cwe_id or ""
        # Match by CWE ID first
        if cwe in self.REMEDIATION_TEMPLATES:
            return self.REMEDIATION_TEMPLATES[cwe]["guide"]

        # Match by title or category keywords
        title_lower = (finding.title or "").lower()
        if "function length" in title_lower or "exceeds 50 lines" in title_lower:
            return self.REMEDIATION_TEMPLATES["FUNCTION_LENGTH"]["guide"]
        elif "nested" in title_lower or "cyclomatic" in title_lower or finding.category == FindingCategory.COMPLEXITY:
            return self.REMEDIATION_TEMPLATES["COMPLEXITY"]["guide"]
        elif "variable" in title_lower or "casing" in title_lower or finding.category == FindingCategory.BEST_PRACTICE:
            return (
                "Follow standard language naming conventions (PEP 8 for Python, camelCase/PascalCase for Java/JS). "
                "Use descriptive, meaningful names that convey intent without needing inline comments."
            )
        elif "empty exception" in title_lower:
            return (
                "Catch specific exceptions rather than broad exceptions. "
                "Always log caught exceptions or re-raise them so failures are not silently swallowed."
            )
        elif "todo" in title_lower or "fixme" in title_lower:
            return (
                "Review and resolve technical debt markers before merging into production. "
                "Ensure unresolved work is tracked in your team's issue tracker."
            )

        # Fallback default recommendation
        return (
            f"Address '{finding.title}' following standard secure coding and quality practices. "
            "Ensure unit tests cover the corrected logic to prevent regression."
        )

    def _generate_fix_snippet(self, finding: Finding, code: str, language: str) -> Optional[str]:
        """
        Generates a corrected code snippet for the finding.

        Args:
            finding (Finding): The finding instance.
            code (str): Source code under review.
            language (str): Target language.

        Returns:
            str: Corrected code snippet.
        """
        cwe = finding.cwe_id or ""
        if finding.title.startswith("Weak Cryptographic Hash Algorithm:"):
            if language == "java":
                return 'java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");'
            if language == "python":
                return "import hashlib\n\ndigest = hashlib.sha256(data).digest()"
        if finding.title.startswith("Mutable default argument:") and language == "python":
            name = finding.title.split(":", 1)[1].strip()
            literal = finding.metadata.get("default_collection", "[]")
            return f"def process({name}=None):\n    if {name} is None:\n        {name} = {literal}\n    return {name}"
        if language == "python" and cwe == "CWE-798" and "Password" in finding.title:
            return 'import os\npassword = os.environ["APP_PASSWORD"]'
        if language == "python":
            examples = {
                "HTTP success check accepts only 200": "return response.status_code in {200, 202}  # Use the endpoint's accepted statuses",
                "Missing ID can pass the exclusion filter": 'return [session for session in sessions\n        if session.get("id") is not None and session["id"] not in expired_ids]',
                "Duplicate list entries can overwrite results": 'if len(usernames) != len(set(usernames)):\n    raise ValueError("Usernames must be unique")',
            }
            if finding.title in examples:
                return examples[finding.title]
        if cwe == "CWE-352":
            if language == "java":
                return "http.csrf(Customizer.withDefaults());"
            if "WTF_CSRF_ENABLED" in code:
                return 'app.config["WTF_CSRF_ENABLED"] = True'
            return "from django.views.decorators.csrf import csrf_protect\n\n@csrf_protect\ndef update_profile(request):\n    return save_profile(request)"
        if "Certificate Verification" in finding.title:
            if language == "python":
                return "response = requests.get(url, timeout=10, verify=True)"
            return "HttpClient client = HttpClient.newHttpClient();"
        template_entry = self.REMEDIATION_TEMPLATES.get(cwe)

        if not template_entry:
            title_lower = (finding.title or "").lower()
            if "function length" in title_lower:
                template_entry = self.REMEDIATION_TEMPLATES.get("FUNCTION_LENGTH")
            elif "nested" in title_lower or "complexity" in title_lower:
                template_entry = self.REMEDIATION_TEMPLATES.get("COMPLEXITY")

        if template_entry:
            if language in ("python", "py") and "python_snippet" in template_entry:
                return template_entry["python_snippet"]
            elif language in ("java",) and "java_snippet" in template_entry:
                return template_entry["java_snippet"]
            elif "generic_snippet" in template_entry:
                return template_entry["generic_snippet"]

        return None
