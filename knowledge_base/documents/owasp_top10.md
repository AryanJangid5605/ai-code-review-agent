# OWASP Top 10 (2021 Edition) — Secure Coding & Vulnerability Reference

## Overview
This reference document details the OWASP Top 10 (2021 Edition) for an AI Code Review & Security Analysis Agent. Each section provides threat descriptions, risk ratings, CWE mappings, vulnerable vs. secure code patterns (Python and Java), detection heuristics, and mitigation strategies for indexing into a RAG vector store.

---

## A01: Broken Access Control
- **Risk Level:** Critical | **CWEs:** CWE-200, CWE-284, CWE-285, CWE-639, CWE-22
- **Description:** Failures in enforcing access policies allow users to view, modify, or delete data beyond their authorized permissions. Includes Insecure Direct Object References (IDOR), vertical/horizontal privilege escalation, path traversal, and CORS misconfigurations.

### Code Patterns: Python (Flask)
```python
# VULNERABLE: Direct record lookup without user ownership verification (IDOR) & Path Traversal
@app.route("/api/invoices/<int:invoice_id>", methods=["GET"])
def get_invoice_vuln(invoice_id):
    invoice = db.session.query(Invoice).filter_by(id=invoice_id).first()
    return jsonify(invoice.to_dict()) if invoice else ("Not found", 404)

@app.route("/download")
def download_vuln():
    filename = request.args.get("file") # Traversal vulnerability via ../
    return send_file(os.path.join("/var/data/uploads", filename))

# SECURE: Scoped query and safe canonical path validation
@app.route("/api/invoices/<int:invoice_id>", methods=["GET"])
@login_required
def get_invoice_secure(invoice_id):
    query = db.session.query(Invoice).filter_by(id=invoice_id)
    if not current_user.is_admin:
        query = query.filter_by(user_id=current_user.id)
    invoice = query.first()
    if not invoice:
        return jsonify({"error": "Invoice not found or access denied"}), 404
    return jsonify(invoice.to_dict())

@app.route("/download")
@login_required
def download_secure():
    base_dir = Path("/var/data/uploads").resolve()
    target = (base_dir / request.args.get("file", "")).resolve()
    if not str(target).startswith(str(base_dir)) or not target.is_file():
        return jsonify({"error": "Access denied"}), 403
    return send_file(target)
```

### Code Patterns: Java (Spring Boot)
```java
// VULNERABLE: Unprotected administrative endpoint and path traversal
@DeleteMapping("/api/admin/users/{id}")
public ResponseEntity<Void> deleteUserVuln(@PathVariable Long id) {
    userService.deleteUser(id); // Accessible by any authenticated user
    return ResponseEntity.noContent().build();
}

// SECURE: Enforce Role-Based Access Control and Path Normalization
@PreAuthorize("hasRole('ADMIN')")
@DeleteMapping("/api/admin/users/{id}")
public ResponseEntity<Void> deleteUserSecure(@PathVariable Long id) {
    userService.deleteUser(id);
    return ResponseEntity.noContent().build();
}

public Path resolveSafePath(Path baseDir, String userInput) {
    Path resolved = baseDir.resolve(userInput).normalize();
    if (!resolved.startsWith(baseDir.normalize())) {
        throw new SecurityException("Path traversal attempt detected");
    }
    return resolved;
}
```

### Detection Heuristics & Mitigation
- **Detection:** Database lookups filtering purely on primary key without user context; admin routes missing `@PreAuthorize` or `@login_required`; file operations on unvalidated paths; `Access-Control-Allow-Origin: *` with credentials.
- **Mitigation:** Enforce domain-level ownership checks; adopt default-deny authorization; use random UUIDs instead of sequential IDs; validate and canonicalize all file paths.

---

## A02: Cryptographic Failures
- **Risk Level:** High | **CWEs:** CWE-259, CWE-327, CWE-328, CWE-311, CWE-319
- **Description:** Inadequate protection of sensitive data in transit and at rest. Includes using broken algorithms (MD5, SHA1, DES, RC4), hardcoded secret keys, predictable random numbers, and cleartext transmission.

### Code Patterns: Python
```python
# VULNERABLE: MD5 hashing, ECB symmetric encryption, hardcoded secrets
import hashlib
from Crypto.Cipher import AES

def hash_pw_vuln(password):
    return hashlib.md5(password.encode()).hexdigest()

def encrypt_vuln(data):
    key = b"hardcoded_key123" # Hardcoded key
    return AES.new(key, AES.MODE_ECB).encrypt(data) # ECB mode leaks patterns

# SECURE: Argon2id/bcrypt and AES-GCM with dynamic nonce
import bcrypt, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def hash_pw_secure(password):
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))

def encrypt_secure(data, key):
    nonce = os.urandom(12) # 96-bit unique nonce per encryption
    return nonce, AESGCM(key).encrypt(nonce, data, None)
```

### Code Patterns: Java
```java
// VULNERABLE: Weak DES cipher and predictable PRNG
Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
Random rand = new Random(); // Predictable token generator

// SECURE: AES-256-GCM and SecureRandom
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
GCMParameterSpec spec = new GCMParameterSpec(128, ivBytes);
cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec);

SecureRandom secureRandom = new SecureRandom();
byte[] token = new byte[32];
secureRandom.nextBytes(token);
```

### Detection Heuristics & Mitigation
- **Detection:** Static literals matching API keys/passwords; calls to `MD5`, `SHA-1`, `DES`, `AES/ECB`, `java.util.Random`, or Python `random` in security contexts; `verify=False` in HTTP clients.
- **Mitigation:** Use Argon2id/bcrypt for passwords; AES-256-GCM or ChaCha20-Poly1305 for symmetric encryption; enforce TLS 1.3 and HSTS; store secrets in cloud KMS or secrets managers.

---

## A03: Injection
- **Risk Level:** Critical | **CWEs:** CWE-78, CWE-79, CWE-89, CWE-90
- **Description:** Untrusted input is interpreted as commands or syntax. Encompasses SQL Injection (SQLi), Cross-Site Scripting (XSS), OS Command Injection, and LDAP/NoSQL injection.

### Code Patterns: Python
```python
# VULNERABLE: SQL string formatting and shell command execution
cursor.execute(f"SELECT * FROM accounts WHERE user = '{user_input}'")
subprocess.Popen(f"ping -c 1 {host_input}", shell=True)

# SECURE: Parameterized query and argument array (shell=False)
cursor.execute("SELECT * FROM accounts WHERE user = ?", (user_input,))
subprocess.run(["ping", "-c", "1", host_input], shell=False, check=True)
```

### Code Patterns: Java
```java
// VULNERABLE: SQL concatenation and runtime shell execution
Statement stmt = conn.createStatement();
ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE email = '" + email + "'");
Runtime.getRuntime().exec("sh -c " + userInput);

// SECURE: PreparedStatement and ProcessBuilder array
String sql = "SELECT * FROM users WHERE email = ?";
PreparedStatement pstmt = conn.prepareStatement(sql);
pstmt.setString(1, email);
ResultSet rs = pstmt.executeQuery();

ProcessBuilder pb = new ProcessBuilder("ping", "-c", "1", sanitizedHost);
pb.start();
```

### Detection Heuristics & Mitigation
- **Detection:** String interpolation or formatting in SQL/HQL/JPQL queries; `shell=True` in Python `subprocess`; unescaped user reflections in template engines (e.g. `| safe`, `th:utext`); LDAP search string concatenation.
- **Mitigation:** Always parameterize SQL queries; avoid invoking shell interpreters; contextual output encoding for HTML/JS; strict input allow-listing with regex/schema validation.

---

## A04: Insecure Design
- **Risk Level:** High | **CWEs:** CWE-209, CWE-256, CWE-501, CWE-840
- **Description:** Architectural and design-level flaws where essential security controls are absent from the system design. Includes missing rate limiting, business logic flaws, trusting client-side pricing, and leaking stack traces.

### Code Patterns: Python
```python
# VULNERABLE: Trusting client-side price payload
@app.route("/api/order", methods=["POST"])
def order_vuln():
    price = request.json["price"] # Client can alter price to 0.01
    charge_card(g.user.id, price)

# SECURE: Server-side authoritative validation and lookup
@app.route("/api/order", methods=["POST"])
def order_secure():
    item_id = request.json["item_id"]
    quantity = int(request.json.get("quantity", 1))
    if quantity < 1 or quantity > 50:
        return jsonify({"error": "Invalid quantity"}), 400
    price = db.get_product_price(item_id) # Server controls price
    charge_card(g.user.id, price * quantity)
```

### Code Patterns: Java
```java
// VULNERABLE: Raw exception details exposed to API callers
@ExceptionHandler(Exception.class)
public ResponseEntity<String> handleExceptionVuln(Exception ex) {
    return ResponseEntity.status(500).body(ex.getMessage() + "\n" + Arrays.toString(ex.getStackTrace()));
}

// SECURE: Generic user error message with internal audit logging
@ExceptionHandler(Exception.class)
public ResponseEntity<Map<String, String>> handleExceptionSecure(Exception ex) {
    logger.error("Internal service failure", ex);
    return ResponseEntity.status(500).body(Map.of("error", "An internal error occurred. Please try again later."));
}
```

### Detection Heuristics & Mitigation
- **Detection:** Financial/order calculations derived from request body parameters; missing rate limiting decorators on auth routes; verbose error handlers returning stack traces.
- **Mitigation:** Threat modeling (STRIDE); enforce state invariants on server; rate limit sensitive operations; return uniform, sanitized error messages.

---

## A05: Security Misconfiguration
- **Risk Level:** High | **CWEs:** CWE-16, CWE-611, CWE-942, CWE-1004
- **Description:** Incomplete or insecure configuration settings across frameworks, servers, or cloud assets. Common issues include enabled debug flags, missing HTTP headers, default credentials, and XML External Entity (XXE) vulnerabilities.

### Code Patterns: Python
```python
# VULNERABLE: Debug enabled in production; unsafe XML parser
app.config["DEBUG"] = True
import xml.etree.ElementTree as ET
tree = ET.fromstring(untrusted_xml) # Vulnerable to XXE

# SECURE: Environment-driven debug mode; defusedxml
app.config["DEBUG"] = os.getenv("FLASK_DEBUG", "0") == "1"
import defusedxml.ElementTree as SafeET
tree = SafeET.fromstring(untrusted_xml) # Blocks XXE and entity expansion
```

### Code Patterns: Java
```java
// VULNERABLE: Default DocumentBuilderFactory parsing XML with DTDs enabled
DocumentBuilder db = DocumentBuilderFactory.newInstance().newDocumentBuilder();
db.parse(inputStream);

// SECURE: Hardened XML factory with external entities disabled
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
DocumentBuilder db = dbf.newDocumentBuilder();
db.parse(inputStream);
```

### Detection Heuristics & Mitigation
- **Detection:** `DEBUG = True`, unconfigured XML parsers, missing cookie flags (`HttpOnly`, `Secure`, `SameSite`), wildcard CORS policies (`*`).
- **Mitigation:** Automated hardening scripts; disable debugging in production; configure CSP, HSTS, X-Content-Type-Options headers; disable external DTDs.

---

## A06: Vulnerable and Outdated Components
- **Risk Level:** High | **CWEs:** CWE-1035, CWE-1104
- **Description:** Developing applications on top of libraries, frameworks, or dependencies with unpatched or publicly disclosed vulnerabilities (CVEs).

### Code Patterns & Manifests
```text
# VULNERABLE Python requirements.txt (unpinned or vulnerable library)
pyyaml==5.1             # Vulnerable to CVE-2020-1747 (arbitrary code execution)
requests                # Unpinned floating version

# SECURE Python requirements.txt (pinned with hashes)
pyyaml==6.0.1 --hash=sha256:40543d95245a81f2a9e...
requests==2.32.3 --hash=sha256:55365413c0f22e45...
```

```xml
<!-- VULNERABLE Java pom.xml (Log4Shell vulnerable release) -->
<dependency>
    <groupId>org.apache.logging.log4j</groupId>
    <artifactId>log4j-core</artifactId>
    <version>2.14.1</version>
</dependency>

<!-- SECURE Java pom.xml (Patched release) -->
<dependency>
    <groupId>org.apache.logging.log4j</groupId>
    <artifactId>log4j-core</artifactId>
    <version>2.23.1</version>
</dependency>
```

### Detection Heuristics & Mitigation
- **Detection:** Dependency versions matching entries in the National Vulnerability Database (NVD) or GitHub Advisory Database; unpinned dependencies.
- **Mitigation:** Software Bill of Materials (SBOM); continuous SCA scanning (`pip-audit`, `safety`, OWASP Dependency-Check, Dependabot); promptly upgrade end-of-life components.

---

## A07: Identification and Authentication Failures
- **Risk Level:** High | **CWEs:** CWE-287, CWE-294, CWE-384, CWE-799
- **Description:** Weaknesses in verifying user identity or sessions, facilitating credential stuffing, brute-forcing, session hijacking, or timing side-channel attacks.

### Code Patterns: Python
```python
# VULNERABLE: Direct string comparison vulnerable to timing side channels
def verify_token_vuln(user_token, secret_token):
    return user_token == secret_token # Leaks length and character prefixes

# SECURE: Constant-time comparison
import hmac
def verify_token_secure(user_token, secret_token):
    return hmac.compare_digest(user_token.encode(), secret_token.encode())
```

### Code Patterns: Java
```java
// SECURE: Spring Security session fixation migration & password encoder
@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.sessionManagement(s -> s.sessionFixation().migrateSession())
            .authorizeHttpRequests(a -> a.anyRequest().authenticated());
        return http.build();
    }
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }
}
```

### Detection Heuristics & Mitigation
- **Detection:** `==` used for comparing auth tokens or hashes; lack of rate limiting on `/login` endpoints; custom un-salted password hash implementations.
- **Mitigation:** Enforce MFA; apply constant-time comparison (`hmac.compare_digest`); invalidate session tokens on logout; regenerate session IDs upon login.

---

## A08: Software and Data Integrity Failures
- **Risk Level:** High | **CWEs:** CWE-494, CWE-502, CWE-829
- **Description:** Ingesting code, libraries, updates, or serialized objects without verifying integrity, leading to untrusted deserialization and arbitrary code execution.

### Code Patterns: Python
```python
# VULNERABLE: Deserializing untrusted data with pickle or unsafe yaml
import pickle, yaml
user_obj = pickle.loads(raw_cookie_data) # Remote Code Execution
config = yaml.load(user_input, Loader=yaml.Loader)

# SECURE: JSON deserialization or safe YAML parsing
import json, yaml
user_obj = json.loads(raw_cookie_data) # Only data, no executable objects
config = yaml.safe_load(user_input)
```

### Code Patterns: Java
```java
// VULNERABLE: Native Java deserialization (ObjectInputStream)
ObjectInputStream ois = new ObjectInputStream(untrustedStream);
Object obj = ois.readObject(); // RCE via gadget chains

// SECURE: Safe JSON serialization using Jackson DTO
ObjectMapper mapper = new ObjectMapper();
UserDto user = mapper.readValue(untrustedStream, UserDto.class);
```

### Detection Heuristics & Mitigation
- **Detection:** `pickle.loads()`, `yaml.load()` without `SafeLoader`, Java `ObjectInputStream.readObject()`, `XMLDecoder`.
- **Mitigation:** Avoid native language object serialization; use plain JSON/Protobuf; implement digital signatures (HMAC/Ed25519) on all serialized state.

---

## A09: Security Logging and Monitoring Failures
- **Risk Level:** Medium / High | **CWEs:** CWE-117, CWE-532, CWE-778
- **Description:** Missing audit logs for sensitive operations, failure to monitor security events, logging plain credentials/PII, or log injection via unescaped CRLF inputs.

### Code Patterns: Python
```python
# VULNERABLE: Log injection (CRLF) and logging credentials
logging.info(f"User login attempt: {username}:{password}")

# SECURE: Structured logging with sanitization and masking
clean_user = re.sub(r"[\r\n]", "_", username)
logger.info("auth_attempt", user=clean_user, status=status) # Passwords excluded
```

### Code Patterns: Java
```java
// VULNERABLE: Direct concatenation allowing CRLF log injection
logger.info("Transaction processed for account: " + accountNumber);

// SECURE: Sanitized log entry preventing log forging
String safeAccount = accountNumber.replaceAll("[\r\n]", "_");
logger.info("Transaction processed for account: {}", safeAccount);
```

### Detection Heuristics & Mitigation
- **Detection:** Logging variables named `password`, `token`, `secret`, `card`; unsanitized user inputs passed to logging methods; empty `catch` blocks.
- **Mitigation:** Strip CRLF characters from logged input; never log secrets or PII; stream logs to centralized, write-protected SIEMs with alert rules.

---

## A10: Server-Side Request Forgery (SSRF)
- **Risk Level:** High | **CWEs:** CWE-918
- **Description:** Server makes requests to unexpected remote destinations based on unvalidated user input, targeting internal subnets, localhost services, or cloud metadata APIs.

### Code Patterns: Python
```python
# VULNERABLE: Direct HTTP request to user-supplied URL
url = request.args.get("webhook_url")
requests.get(url, timeout=5) # Attacker can hit 169.254.169.254 or localhost

# SECURE: Host validation, DNS resolution, and private IP rejection
import ipaddress, socket
from urllib.parse import urlparse

def is_safe_destination(url):
    hostname = urlparse(url).hostname
    if not hostname: return False
    ips = [sockaddr[0] for _, _, _, _, sockaddr in socket.getaddrinfo(hostname, None)]
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            return False
    return True
```

### Code Patterns: Java
```java
// VULNERABLE: Opening connection directly to user URL
URL target = new URL(userProvidedUrl);
InputStream is = target.openConnection().getInputStream();

// SECURE: Validate IP address before establishing connection
URL target = new URL(userProvidedUrl);
InetAddress address = InetAddress.getByName(target.getHost());
if (address.isLoopbackAddress() || address.isSiteLocalAddress() || address.isLinkLocalAddress()) {
    throw new SecurityException("Access to internal network is prohibited");
}
```

### Detection Heuristics & Mitigation
- **Detection:** Outbound HTTP client calls (`requests.get`, `urlopen`, `HttpClient.send`) where URL host is sourced from user request.
- **Mitigation:** Validate target IPs against private address blocks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `169.254.169.254`); enforce IMDSv2 on cloud instances; disable HTTP redirects.
