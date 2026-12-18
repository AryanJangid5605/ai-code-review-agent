"""Static text fixtures. Each expected excerpt is the actual detector match."""
import pytest

from agents.security_agent import SecurityAgent


@pytest.mark.parametrize(("rule", "source", "excerpt"), [
    ("SQL-001", '"SELECT name FROM people " + name', 'SELECT name FROM people " + name'),
    ("SQL-002", 'f"SELECT {name}"', 'f"SELECT {name}'),
    ("SQL-003", '"SELECT %s" % name', '"SELECT %s" % name'),
    ("SQL-004", '"SELECT {}".format(name)', '"SELECT {}".format('),
    ("SQL-005", 'executeQuery("query " + name)', 'executeQuery("query " +'),
    ("SQL-006", 'db.execute(f"{value}")', '.execute(f"'),
    ("XSS-001", 'node.innerHTML = value;', '.innerHTML = value'),
    ("XSS-002", 'document.write(value)', 'document.write('),
    ("XSS-003", 'dangerouslySetInnerHTML = { __html: value }', 'dangerouslySetInnerHTML = { __html:'),
    ("XSS-004", 'mark_safe(name)', 'mark_safe(name)'),
    ("XSS-005", 'render_template_string(name)', 'render_template_string(name)'),
    ("XSS-006", 'response.getWriter().print(request.getParameter(name))',
     'response.getWriter().print(request.getParameter'),
    ("CMD-001", 'os.system(command)', 'os.system(command)'),
    ("CMD-002", 'subprocess.run(command, shell=True)', 'subprocess.run(command, shell=True'),
    ("CMD-003", 'Runtime.getRuntime().exec("tool " + name)', 'Runtime.getRuntime().exec("tool " +'),
    ("CMD-004", 'new ProcessBuilder("cmd", "/c", name);', 'new ProcessBuilder("cmd", "/c", name)'),
    ("CMD-005", 'execSync("tool " + name)', 'execSync("tool " +'),
    ("CRYPTO-001", 'MessageDigest.getInstance("MD5")', 'MessageDigest.getInstance("MD5")'),
    ("CRYPTO-002", 'hashlib.sha1(data)', 'hashlib.sha1('),
    ("CRYPTO-003", 'Cipher.getInstance("DES")', 'Cipher.getInstance("DES"'),
    ("CRYPTO-004", 'AES.MODE_ECB', 'MODE_ECB'),
    ("CRYPTO-005", 'new java.util.Random()', 'new java.util.Random()'),
    ("DESER-001", 'pickle.loads(data)', 'pickle.loads('),
    ("DESER-002", 'yaml.load(data)', 'yaml.load('),
    ("DESER-003", 'marshal.loads(data)', 'marshal.loads('),
    ("DESER-004", 'stream.readObject()', '.readObject()'),
    ("DESER-005", 'new java.beans.XMLDecoder(stream)', 'new java.beans.XMLDecoder('),
    ("PATH-001", 'open(base + name)', 'open(base + name)'),
    ("PATH-002", 'send_file(request.args)', 'send_file(request.'),
    ("PATH-003", 'os.path.join(base, request.args)', 'os.path.join(base, request.args'),
    ("PATH-004", 'new File(request.getParameter(name))', 'new File(request.getParameter'),
    ("PATH-005", 'fs.readFile(req.query.name)', 'fs.readFile(req.query'),
    ("AUTH-002", 'call(verify=False)', 'verify=False'),
    ("AUTH-003", '{"alg": "none"}', '"alg": "none"'),
    ("AUTH-005", '@app.route("/admin")\r\ndef index():\r\n    pass', '@app.route("/admin")\r\ndef index():'),
    ("CSRF-001", 'WTF_CSRF_ENABLED = False', 'WTF_CSRF_ENABLED = False'),
    ("CRED-005", 'header = "-----BEGIN PRIVATE KEY-----"', '-----BEGIN PRIVATE KEY-----'),
])
def test_pattern_range_and_stable_id(rule, source, excerpt):
    source = "# synthetic\r\n" + source
    finding, = [f for f in SecurityAgent().analyze(source, "python") if f.rule_id == "SEC-" + rule]
    assert extract(source, finding.evidence) == finding.evidence.display_text == excerpt


def extract(source, span):
    lines = source.splitlines(keepends=True)
    start = sum(len(line) for line in lines[:span.start_line - 1]) + span.start_column - 1
    end = sum(len(line) for line in lines[:span.end_line - 1]) + span.end_column
    return source[start:end]


@pytest.mark.parametrize(("rule", "source", "literal"), [
    ("CRED-001", 'pwd = "fictional"', '"fictional"'),
    ("CRED-002", 'api_key = "fictional"', '"fictional"'),
    ("CRED-003", "AKIA" + "A" * 16, "AKIA" + "A" * 16),
    ("CRED-004", 'secret_access_key = "' + "A" * 40 + '"', '"' + "A" * 40 + '"'),
    ("CRED-006", "ghp_" + "A" * 36, "ghp_" + "A" * 36),
    ("AUTH-001", 'if token == "fictional":', '"fictional"'),
    ("AUTH-004", 'default_password = "fictional"', '"fictional"'),
])
def test_secret_ranges_reference_original_but_display_redaction(rule, source, literal):
    finding, = [f for f in SecurityAgent().analyze(source, "java") if f.rule_id == "SEC-" + rule]
    assert extract(source, finding.evidence) == literal
    assert "[REDACTED]" in finding.code_snippet
    assert literal not in finding.model_dump_json()


def test_overlapping_rules_redact_even_a_suppressed_second_secret():
    source = 'pwd = "first-value"; subprocess.run(api_key="second-value", shell=True)'
    findings = SecurityAgent().analyze(source, "python")
    command, = [f for f in findings if f.rule_id == "SEC-CMD-002"]
    assert 'api_key="[REDACTED]"' in command.code_snippet
    assert all("second-value" not in f.model_dump_json() for f in findings)


def test_ast_unicode_offsets_and_multiline_call():
    source = (
        "import hmac, sqlite3\r\n"
        "def check(key, data, supplied, db, name):\r\n"
        "    digest = hmac.new(key, data, 'sha256').hexdigest()\r\n"
        "    café = '☕'; valid = digest == supplied\r\n"
        "    conn = sqlite3.connect(db)\r\n"
        "    conn.execute(\r\n"
        "        f'SELECT * FROM people WHERE name = {name}'\r\n"
        "    )\r\n"
    )
    findings = {f.rule_id: f for f in SecurityAgent().analyze(source, "python")}
    for rule, expected in [
        ("SEC-AUTH-006", "digest == supplied"),
        ("SEC-SQL-002", "f'SELECT * FROM people WHERE name = {name}'"),
    ]:
        assert extract(source, findings[rule].evidence) == findings[rule].code_snippet == expected


def test_pickle_alias_highlights_the_actual_multiline_call():
    source = (
        "from pickle import loads as decode\n"
        "def parse(headers, raw):\n"
        "    if headers.get('Content-Type') == 'application/x-python-pickle':\n"
        "        return decode(\n            raw\n        )\n"
    )
    finding, = [f for f in SecurityAgent().analyze(source, "python") if f.rule_id == "SEC-DESER-001"]
    assert extract(source, finding.evidence) == finding.code_snippet == "decode(\n            raw\n        )"


def test_java_csrf_uses_the_same_id_as_python():
    source = "class Config { void apply(Http http) { http.csrf().disable(); } }"
    finding, = SecurityAgent().analyze(source, "java")
    assert finding.rule_id == "SEC-CSRF-001"
    assert extract(source, finding.evidence) == finding.code_snippet == ".csrf().disable("
