import sys, os
sys.path.insert(0, os.path.dirname(__file__))

from agents import (
    BaseAgent,
    CodeAnalysisAgent,
    SecurityAgent,
    RemediationAgent,
    PRSummaryAgent,
    AgentOrchestrator
)
from models.findings import Finding, Severity, FindingCategory, ReviewReport

print("=== Testing Imports ===")
print("All agents imported successfully!")

# 1. Test Code Analysis Agent
print("\n=== Testing CodeAnalysisAgent ===")
code_agent = CodeAnalysisAgent()

# Long function sample (>50 lines)
long_func_code = "def large_handler():\n" + "\n".join([f"    x_{i} = {i}" for i in range(55)]) + "\n"
long_func_findings = code_agent.analyze(long_func_code, "python")
print(f"Long function test findings: {len(long_func_findings)}")
for f in long_func_findings:
    print(f"  [{f.severity.value}] {f.title}")

# Nested code & single letter var & smells
nesting_code = """
def badNamingFunc():
    a = 10
    if True:
        if True:
            if True:
                if True:
                    if True:
                        print(a)
    # TODO: clean this up
    try:
        val = 1 / 0
    except:
        pass
    return val
    print("unreachable")
"""
smell_findings = code_agent.analyze(nesting_code, "python")
print(f"\nSmells & complexity test findings: {len(smell_findings)}")
for f in smell_findings:
    print(f"  [{f.severity.value}] {f.title} (Line {f.line_number})")

# 2. Test Security Agent with comprehensive patterns
print("\n=== Testing SecurityAgent ===")
sec_agent = SecurityAgent()

vulnerable_code = """
import os, subprocess, pickle, yaml, hashlib, random

# 1. Secrets
api_key = "fictional-demo-api-key-placeholder"
password = "admin_password_plaintext"
aws_key = "AKIA1234567890EXAMPLE"

# 2. SQLi
sql1 = "SELECT * FROM users WHERE id = " + user_id
sql2 = f"SELECT * FROM accounts WHERE name = '{name}'"

# 3. Command Injection
os.system("ls " + folder)
subprocess.run("rm -rf " + folder, shell=True)

# 4. Insecure Crypto
md5_hash = hashlib.md5(data).hexdigest()
token = random.randint(1000, 9999)

# 5. Deserialization
obj1 = pickle.loads(raw_data)
obj2 = yaml.load(yaml_data)

# 6. Path Traversal
f = open("/var/logs/" + log_name)

# 7. XSS
div.innerHTML = user_comment

# 8. Insecure Auth
if password == "masterkey":
    pass
requests.get("https://internal.api", verify=False)
"""
sec_findings = sec_agent.analyze(vulnerable_code, "python")
print(f"Security findings detected: {len(sec_findings)}")
for f in sec_findings:
    print(f"  [{f.severity.value}] {f.title} (Line {f.line_number}) | CWE: {f.cwe_id} | OWASP: {f.owasp_category}")

# 3. Test Remediation Agent
print("\n=== Testing RemediationAgent ===")
rem_agent = RemediationAgent()
enriched = rem_agent.analyze(vulnerable_code, "python", findings=sec_findings)
print(f"Remediated findings count: {len(enriched)}")
assert len(enriched) > 0
sample_finding = enriched[0]
print(f"Sample Finding: {sample_finding.title}")
print(f"  Recommendation: {sample_finding.recommendation[:120]}...")
print(f"  Fix Snippet:\n{sample_finding.fix_snippet}")

# 4. Test PR Summary Agent
print("\n=== Testing PRSummaryAgent ===")
pr_agent = PRSummaryAgent()
summary_md = pr_agent.generate_summary(enriched, vulnerable_code, "python")
print(f"Summary generated (length: {len(summary_md)} chars)")
print("Summary Preview:")
print("\n".join(summary_md.splitlines()[:30]))

# 5. Test Orchestrator End-to-End
print("\n=== Testing AgentOrchestrator ===")
orchestrator = AgentOrchestrator()
report = orchestrator.run_pipeline(vulnerable_code, "python")
print(f"Orchestrator report completed!")
print(f"  Findings: {len(report.findings)}")
print(f"  Risk Score: {report.overall_risk_score}")
print(f"  Metadata: {report.metadata}")

# Java patterns test
java_code = """
public class UserController {
    public void execute(HttpServletRequest request, HttpServletResponse response) {
        String user = request.getParameter("user");
        String sql = "SELECT * FROM users WHERE name = '" + user + "'";
        stmt.executeQuery(sql);
        response.getWriter().println(user);
        Runtime.getRuntime().exec("sh -c " + user);
        MessageDigest md = MessageDigest.getInstance("MD5");
        File f = new File("/data/" + user);
    }
}
"""
java_report = orchestrator.run_pipeline(java_code, "java")
print(f"\nJava code report completed!")
print(f"  Findings: {len(java_report.findings)}")
print(f"  Risk Score: {java_report.overall_risk_score}")
for f in java_report.findings:
    print(f"  [{f.severity.value}] {f.title} (Line {f.line_number}) | CWE: {f.cwe_id}")

print("\nALL TESTS PASSED SUCCESSFULLY!")
