# Secure Coding Guidelines for Java

## 1. Overview & JVM Security Architecture
Java enterprise applications power critical banking, healthcare, e-commerce, and cloud backend systems. While the Java Virtual Machine (JVM) provides managed memory safety and type safety, modern Java applications are susceptible to injection attacks, deserialization exploits, broken access controls, and cryptographic weaknesses. This document establishes secure coding standards, anti-patterns, and concrete remediation examples in Java for automated AI code review agents and RAG-driven static analysis.

---

## 2. Input Validation and Data Sanitization

### Principles
- Validate all incoming untrusted data using allowlists (whitelists) rather than denylists (blocklists).
- Utilize standard Java validation frameworks such as Jakarta Bean Validation (JSR 380 / Hibernate Validator) on domain entities and Data Transfer Objects (DTOs).
- Use robust validation libraries such as Apache Commons Validator or OWASP ESAPI to validate complex formats (URLs, email addresses, credit cards, dates).
- Reject malicious or malformed inputs early before passing data to business logic layers.

### Vulnerable and Secure Patterns
```java
// VULNERABLE: Manual, incomplete string validation allowing arbitrary characters
public class UserControllerVuln {
    public void registerUser(String username, String email, int age) {
        // Flaw: Basic null check; does not restrict special characters or enforce length limits
        if (username == null || username.isEmpty()) {
            throw new IllegalArgumentException("Username is required");
        }
        // Allows SQL/Script injection payloads and invalid emails
    }
}

// SECURE: Jakarta Bean Validation (JSR 380) with declarative annotations
import jakarta.validation.constraints.*;
import org.apache.commons.validator.routines.EmailValidator;

public class UserRegistrationDto {

    @NotNull(message = "Username cannot be null")
    @Size(min = 3, max = 30, message = "Username must be between 3 and 30 characters")
    @Pattern(regexp = "^[a-zA-Z0-9_-]+$", message = "Username must be alphanumeric with underscores or hyphens")
    private String username;

    @NotBlank(message = "Email is required")
    @Email(message = "Email format is invalid")
    private String email;

    @Min(value = 18, message = "User must be at least 18 years old")
    @Max(value = 120, message = "Age must not exceed 120")
    private int age;

    // Getters and setters omitted for brevity

    public boolean isValidEmailStrict() {
        // Additional Apache Commons Validator verification
        return EmailValidator.getInstance().isValid(this.email);
    }
}
```

---

## 3. SQL Injection Prevention & ORM Hardening

### Principles
- Never assemble SQL, JPQL, or HQL query strings using string concatenation (`+`), `String.format()`, or `StringBuilder`.
- Use JDBC `PreparedStatement` with parameterized placeholders (`?`) for raw database interactions.
- When using JPA or Hibernate, always bind parameters using named query parameters (`:paramName`) or the Criteria API.
- Be vigilant with native queries (`@Query(nativeQuery = true)`), ensuring all user inputs are passed via bound parameters.

### Vulnerable and Secure Patterns: JDBC, JPA & Hibernate
```java
// VULNERABLE: Direct JDBC string concatenation
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

public class AccountDaoVuln {
    public ResultSet getAccount(Connection conn, String accountId) throws Exception {
        Statement stmt = conn.createStatement();
        // Flaw: String concatenation enables SQL injection (e.g. accountId = "1' OR '1'='1")
        String query = "SELECT * FROM accounts WHERE id = '" + accountId + "'";
        return stmt.executeQuery(query);
    }
}

// SECURE: JDBC PreparedStatement with parameterized binding
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

public class AccountDaoSecure {
    public void getAccount(Connection conn, String accountId) throws Exception {
        String query = "SELECT id, balance, owner_name FROM accounts WHERE id = ?";
        try (PreparedStatement pstmt = conn.prepareStatement(query)) {
            // Remediated: Input bound as a literal data parameter, preventing interpretation as SQL commands
            pstmt.setString(1, accountId);
            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    // Process results safely
                }
            }
        }
    }
}
```

```java
// VULNERABLE: JPA / Hibernate JPQL string concatenation
import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;

public class UserRepoVuln {
    public User findByEmail(EntityManager em, String email) {
        // Flaw: JPQL injection vulnerability via string concatenation
        String jpql = "SELECT u FROM User u WHERE u.email = '" + email + "'";
        return (User) em.createQuery(jpql).getSingleResult();
    }
}

// SECURE: JPA Named Parameter Binding
import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;

public class UserRepoSecure {
    public User findByEmail(EntityManager em, String email) {
        // Remediated: Parameter binding with typed query
        String jpql = "SELECT u FROM User u WHERE u.email = :email";
        TypedQuery<User> query = em.createQuery(jpql, User.class);
        query.setParameter("email", email);
        return query.getSingleResult();
    }
}
```

---

## 4. Cross-Site Scripting (XSS) Prevention & Response Headers

### Principles
- Untrusted user data rendered in web pages must be contextually encoded based on where it appears (HTML body, attribute, JavaScript variable, URL parameter).
- Utilize the OWASP Java Encoder library for contextual sanitization.
- In template engines like Thymeleaf or JSP, ensure autoescaping is enabled; avoid unescaped tags (`th:utext` in Thymeleaf or `<%= ... %>` without `c:out` in JSP).
- Enforce a robust Content Security Policy (CSP) header through Spring Security to mitigate the execution of injected scripts.

### Vulnerable and Secure Patterns
```java
// VULNERABLE: Direct echo of unescaped input into HTTP response
import jakarta.servlet.http.HttpServletResponse;
import java.io.PrintWriter;

public class SearchServletVuln {
    public void renderResult(HttpServletResponse response, String query) throws Exception {
        response.setContentType("text/html");
        PrintWriter out = response.getWriter();
        // Flaw: XSS payload in query (e.g. <script>alert(1)</script>) executes in browser
        out.println("<h2>Search results for: " + query + "</h2>");
    }
}

// SECURE: OWASP Java Encoder contextual output encoding
import org.owasp.encoder.Encode;
import jakarta.servlet.http.HttpServletResponse;
import java.io.PrintWriter;

public class SearchServletSecure {
    public void renderResult(HttpServletResponse response, String query) throws Exception {
        response.setContentType("text/html; charset=UTF-8");
        PrintWriter out = response.getWriter();
        // Remediated: HTML-encodes metacharacters (<, >, &, ", ')
        String safeQuery = Encode.forHtml(query);
        out.println("<h2>Search results for: " + safeQuery + "</h2>");
    }
}
```

```java
// SECURE: Spring Security Content Security Policy (CSP) Configuration
@Configuration
@EnableWebSecurity
public class WebSecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            .headers(headers -> headers
                .contentSecurityPolicy(csp -> csp
                    .policyDirectives("default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none';")
                )
                .frameOptions(frame -> frame.deny())
                .xssProtection(xss -> xss.disable()) // Modern browsers rely on CSP instead of legacy X-XSS-Protection
            );
        return http.build();
    }
}
```

---

## 5. Authentication, Password Hashing & Session Lifecycle

### Principles
- Passwords must be hashed using adaptive, salted key-derivation functions: `BCryptPasswordEncoder` (work factor >= 12) or `Argon2PasswordEncoder`.
- Protect against session fixation by invalidating existing sessions and migrating attributes upon authentication.
- Limit concurrent sessions per user account to prevent unauthorized session sharing.
- Use cryptographically signed and encrypted tokens (JWTs) with short expiration windows; validate issuer, audience, and signature algorithm strictly.

### Vulnerable and Secure Patterns
```java
// VULNERABLE: Fast hashing (SHA-256) and manual credential verification
import java.security.MessageDigest;

public class AuthServiceVuln {
    public boolean checkPassword(String password, String storedHash) throws Exception {
        // Flaw: SHA-256 is vulnerable to high-speed hardware brute-forcing and lacks unique salts
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(password.getBytes());
        StringBuilder hexString = new StringBuilder();
        for (byte b : hash) {
            hexString.append(String.format("%02x", b));
        }
        return hexString.toString().equals(storedHash);
    }
}

// SECURE: Spring Security BCryptPasswordEncoder and Session Management
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        // Remediated: BCrypt with work factor of 12
        return new BCryptPasswordEncoder(12);
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .sessionManagement(session -> session
                // Remediated: Defends against session fixation attacks
                .sessionFixation().migrateSession()
                .maximumSessions(1)
                .maxSessionsPreventsLogin(true)
            )
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/auth/**", "/public/**").permitAll()
                .requestMatchers("/api/admin/**").hasRole("ADMIN")
                .anyRequest().authenticated()
            );
        return http.build();
    }
}
```

---

## 6. Cryptography & Key Management (JCA/JCE)

### Principles
- Always use the Java Cryptography Architecture (JCA/JCE) with modern, authenticated ciphers: `AES/GCM/NoPadding`.
- Deprecate insecure and broken algorithms: `DES`, `DESede` (3DES), `RC4`, `Blowfish`, `MD5`, `SHA-1`.
- Avoid unauthenticated cipher modes like `AES/ECB/PKCS5Padding` or `AES/CBC` without an HMAC.
- Use `java.security.SecureRandom` instead of `java.util.Random` for nonces, salts, and tokens.
- Never hardcode cryptographic keys or passphrases in bytecode or source files.

### Vulnerable and Secure Patterns
```java
// VULNERABLE: Insecure DES cipher in ECB mode with java.util.Random
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.Random;

public class CryptoServiceVuln {
    public byte[] encryptVuln(byte[] data, byte[] keyBytes) throws Exception {
        // Flaw: DES uses a weak 56-bit key; ECB mode leaks structural patterns
        SecretKeySpec key = new SecretKeySpec(keyBytes, "DES");
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }

    public long generateNonceVuln() {
        // Flaw: java.util.Random produces deterministic, predictable sequences
        return new Random().nextLong();
    }
}

// SECURE: AES-256-GCM authenticated encryption and SecureRandom
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.SecureRandom;

public class CryptoServiceSecure {
    private static final String CIPHER_ALGO = "AES/GCM/NoPadding";
    private static final int TAG_BIT_LENGTH = 128;
    private static final int IV_BYTE_LENGTH = 12; // 96 bits recommended for GCM

    private final SecureRandom secureRandom = new SecureRandom();

    public byte[] generateIv() {
        // Remediated: SecureRandom generates cryptographically strong random nonces
        byte[] iv = new byte[IV_BYTE_LENGTH];
        secureRandom.nextBytes(iv);
        return iv;
    }

    public byte[] encryptAesGcm(byte[] plaintext, SecretKey key, byte[] iv) throws Exception {
        // Remediated: AES-GCM guarantees confidentiality and ciphertext authenticity
        Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
        GCMParameterSpec spec = new GCMParameterSpec(TAG_BIT_LENGTH, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
        return cipher.doFinal(plaintext);
    }

    public byte[] decryptAesGcm(byte[] ciphertext, SecretKey key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
        GCMParameterSpec spec = new GCMParameterSpec(TAG_BIT_LENGTH, iv);
        cipher.init(Cipher.DECRYPT_MODE, key, spec);
        return cipher.doFinal(ciphertext);
    }
}
```

---

## 7. Serialization Security & Deserialization Defense

### Principles
- Never use native Java serialization (`ObjectInputStream.readObject()`) to deserialize untrusted data. It exposes applications to arbitrary remote code execution via gadget chains (Ysoserial).
- If native deserialization is unavoidable, configure Look-Ahead Object Input Streams (JEP 290 serialization filters) to restrict allowable class types.
- Migrate to standardized data formats like JSON (Jackson, Gson) or Protocol Buffers.
- In Jackson, disable default typing (`enableDefaultTyping()`) or restrict polymorphic type handling to an explicit allowlist to prevent RCE.

### Vulnerable and Secure Patterns
```java
// VULNERABLE: Unchecked native Java deserialization
import java.io.InputStream;
import java.io.ObjectInputStream;

public class DeserializationVuln {
    public Object processUntrustedStream(InputStream stream) throws Exception {
        // Flaw: Directly reading untrusted objects enables remote code execution
        try (ObjectInputStream ois = new ObjectInputStream(stream)) {
            return ois.readObject();
        }
    }
}

// SECURE: Safe JSON deserialization using Jackson with explicit DTOs
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import java.io.InputStream;

public class DeserializationSecure {
    // Remediated: Default typing is disabled; JSON deserialization maps strictly to concrete classes
    private final ObjectMapper mapper = JsonMapper.builder().build();

    public CustomerDto processUntrustedStream(InputStream stream) throws Exception {
        return mapper.readValue(stream, CustomerDto.class);
    }
}

// SECURE: JEP 290 Serialization Filter (when native serialization is required)
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectInputFilter;

public class NativeFilterSecure {
    public Object readSafeObject(InputStream stream) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(stream)) {
            // Remediated: Strict filter allows only approved DTO class and limits stream depth
            ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(
                "com.example.dto.SafePayload;!*"
            );
            ois.setObjectInputFilter(filter);
            return ois.readObject();
        }
    }
}
```

---

## 8. File Handling & Filesystem Security

### Principles
- Prevent Path Traversal (CWE-22) by resolving and canonicalizing all relative file paths using `Path.normalize()` and verifying boundaries against base directories.
- Create temporary files using `java.nio.file.Files.createTempFile` with restrictive POSIX file permissions (0600) rather than `File.createTempFile`.
- Validate file uploads strictly by verifying content type, file magic bytes (MIME sniffing), and maximum allowable file size limits.

### Vulnerable and Secure Patterns
```java
// VULNERABLE: Direct path concatenation allowing path traversal
import java.io.File;
import java.io.FileInputStream;

public class FileServiceVuln {
    public FileInputStream getFile(String baseDir, String userFileName) throws Exception {
        // Flaw: userFileName="../../etc/passwd" traverses outside baseDir
        File file = new File(baseDir, userFileName);
        return new FileInputStream(file);
    }
}

// SECURE: Path normalization, boundary verification, and safe temp files
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.UUID;

public class FileServiceSecure {

    public Path getSafeFilePath(Path baseDir, String userFileName) {
        Path basePath = baseDir.toAbsolutePath().normalize();
        Path targetPath = basePath.resolve(userFileName).normalize();

        // Remediated: Enforce that the target file path resides strictly within the designated base directory
        if (!targetPath.startsWith(basePath)) {
            throw new SecurityException("Unauthorized directory traversal attempted");
        }
        if (!Files.isRegularFile(targetPath)) {
            throw new IllegalArgumentException("Requested resource is not a valid file");
        }
        return targetPath;
    }

    public Path createSecureTemporaryFile() throws Exception {
        // Remediated: Creates temp file with POSIX permissions restricting access to owner only (rw-------)
        return Files.createTempFile(
            "app-upload-",
            ".tmp",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
        );
    }
}
```

---

## 9. CSRF (Cross-Site Request Forgery) Protection

### Principles
- Enable synchronizer token protection by default on all state-changing HTTP methods (POST, PUT, DELETE, PATCH).
- In Spring Security, keep CSRF protection enabled unless the application uses stateless token-based authentication (e.g. pure Bearer JWTs without cookies).
- Set the `SameSite` attribute on session and authentication cookies to `Strict` or `Lax`.

### Vulnerable and Secure Patterns
```java
// VULNERABLE: Disabling CSRF protection on cookie-authenticated web applications
@Configuration
@EnableWebSecurity
public class InsecureCsrfConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        // Flaw: Disabling CSRF leaves browser-based cookie sessions vulnerable to CSRF attacks
        http.csrf(csrf -> csrf.disable());
        return http.build();
    }
}

// SECURE: Spring Security CSRF Protection with SameSite Cookie Configuration
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;

@Configuration
public class SecureCsrfConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf
                // Remediated: CSRF token stored in an HttpOnly-disabled cookie for SPA frontends (Angular/React),
                // requiring frontend to send X-XSRF-TOKEN header
                .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
            );
        return http.build();
    }
}
```

---

## 10. Dependency Management & Supply Chain Security

### Principles
- Maintain a complete Software Bill of Materials (SBOM) for all production builds using plugins like CycloneDX or Syft.
- Integrate the OWASP Dependency-Check plugin into Maven or Gradle builds to automatically fail builds on high-severity CVEs.
- Lock dependency versions and enforce SHA-512 checksum validation for build dependencies.

### Secure Maven Configuration
```xml
<!-- SECURE: OWASP Dependency-Check Maven Plugin in pom.xml -->
<project>
    <build>
        <plugins>
            <plugin>
                <groupId>org.owasp</groupId>
                <artifactId>dependency-check-maven</artifactId>
                <version>9.0.9</version>
                <configuration>
                    <!-- Fail build if any dependency has a CVSS score >= 7.0 (High/Critical) -->
                    <failBuildOnCVSS>7.0</failBuildOnCVSS>
                    <format>ALL</format>
                    <suppressionFile>owasp-suppressions.xml</suppressionFile>
                </configuration>
                <executions>
                    <execution>
                        <goals>
                            <goal>check</goal>
                        </goals>
                    </execution>
                </executions>
            </plugin>
        </plugins>
    </build>
</project>
```

---

## 11. Logging Security & Log Injection (Logback / SLF4J)

### Principles
- Prevent Log Injection (CRLF / CWE-117) by neutralizing carriage return (`\r`) and line feed (`\n`) characters in logged user inputs.
- Never write credentials, authentication tokens, session IDs, or Personally Identifiable Information (PII) to application logs.
- Configure Logback or Log4j2 pattern converters to automatically mask sensitive fields (credit cards, SSNs, passwords).

### Vulnerable and Secure Patterns
```java
// VULNERABLE: Direct concatenation of untrusted input to logger
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class PaymentServiceVuln {
    private static final Logger logger = LoggerFactory.getLogger(PaymentServiceVuln.class);

    public void processPayment(String userAccount, String rawCardNumber, String transactionNote) {
        // Flaw 1: Log Injection via CRLF in transactionNote
        // Flaw 2: Sensitive Cardholder Data (PCI-DSS violation) written to log file
        logger.info("Payment: user=" + userAccount + ", card=" + rawCardNumber + ", note=" + transactionNote);
    }
}

// SECURE: Sanitization and parameterized logging with masking
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class PaymentServiceSecure {
    private static final Logger logger = LoggerFactory.getLogger(PaymentServiceSecure.class);

    private String sanitize(String input) {
        if (input == null) return "";
        // Remediated: Strip newline characters to prevent log header tampering and forged entries
        return input.replaceAll("[\r\n]", "_");
    }

    private String maskCardNumber(String card) {
        if (card != null && card.length() >= 4) {
            return "****-****-****-" + card.substring(card.length() - 4);
        }
        return "****";
    }

    public void processPayment(String userAccount, String rawCardNumber, String transactionNote) {
        // Remediated: Sensitive data masked, inputs sanitized, parameterized SLF4J logging
        logger.info(
            "Payment processed: account={}, card={}, note={}",
            sanitize(userAccount),
            maskCardNumber(rawCardNumber),
            sanitize(transactionNote)
        );
    }
}
```

---

## 12. Automated Java Security Review Checklist & Rule Map

| Category | Insecure Code Indicator | Remediation Action |
| :--- | :--- | :--- |
| **SQL Injection** | `Statement.executeQuery(String + ...)` | Replace with `PreparedStatement` or JPA bound parameters |
| **Deserialization** | `new ObjectInputStream(...)` / `.readObject()` | Migrate to Jackson JSON DTOs or enforce JEP 290 filters |
| **XSS** | Unescaped user variables in JSP/Thymeleaf (`th:utext`) | Use `th:text` or OWASP Java Encoder `Encode.forHtml()` |
| **Weak Crypto** | `Cipher.getInstance("DES...")` or `AES/ECB/...` | Upgrade to `AES/GCM/NoPadding` with 128-bit tag |
| **Predictable PRNG** | `new java.util.Random()` in security context | Use `java.security.SecureRandom` |
| **Path Traversal** | `new File(dir, userInput)` without `.normalize()` check | Validate `targetPath.startsWith(basePath)` |
| **CSRF Bypass** | `.csrf(csrf -> csrf.disable())` with cookie auth | Enable Spring Security CSRF with token repository |
| **Log Injection** | `logger.info("..." + userInput)` | Strip CRLF (`[\r\n]`) and use parameterized format strings |
