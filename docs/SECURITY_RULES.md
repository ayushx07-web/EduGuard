# EduGuard Security Rules Documentation

> Plain-English explanation of every security mechanism in this project, including honest limitations.

---

## Detection Rules

### Rule A — BRUTE_FORCE

**What it detects:** An attacker trying to guess one user's password by submitting many wrong passwords quickly.

**How it works:**
1. After each failed login with `reason=WRONG_PASSWORD`, we count how many failed attempts exist in `login_log` for that email in the last 5 minutes.
2. If the count reaches 3 (configurable via `eduguard.max-failed-attempts`), `AlertService.checkBruteForce()` takes action.

**Action taken:**
- If the user is NOT an ADMIN: set `locked=true`, `lockedUntil = now + 15 minutes`. Future login attempts return `401 "Invalid email or password"` while the lock is active.
- Always create a `BRUTE_FORCE` alert with status `OPEN`.

**Why ADMIN is never locked:** If the only admin account is locked, nobody can unlock it (only admins can unlock). This would be a denial-of-service on system recovery. We alert instead.

**Configuration:** `max-failed-attempts=3`, `failed-window-minutes=5`, `lock-minutes=15`

---

### Rule B — SUSPICIOUS_IP

**What it detects:** One IP address trying to log into many different accounts — a credential-stuffing or account-scanning attack.

**How it works:**
1. After each failed login (WRONG_PASSWORD or UNKNOWN_EMAIL), we count how many *distinct* email addresses have failed from the same IP in the last 10 minutes using `COUNT(DISTINCT userEmail)`.
2. If the count reaches 3 (configurable via `eduguard.ip-distinct-emails-limit`), a `SUSPICIOUS_IP` alert is created.

**Action taken:** Create a `SUSPICIOUS_IP` alert only. No automatic blocking — an admin can review and block the IP at the network level.

**Configuration:** `ip-window-minutes=10`, `ip-distinct-emails-limit=3`

---

### Rule C — NEW_IP_LOGIN

**What it detects:** A successful login from an IP address this user has never used before — could indicate account takeover.

**How it works:**
1. On every successful login, check if `login_log` has a row with `userEmail=X AND ipAddress=Y AND success=true`.
2. If no such row exists, the IP is new → create a `NEW_IP_LOGIN` alert.
3. Skip if this is the user's very first successful login ever (they have no history to compare against).

**Action taken:** Create a low-importance `NEW_IP_LOGIN` alert. No lockout — the login already succeeded.

---

### Duplicate Alert Suppression

All three rules check before creating a new alert: if an OPEN alert with the same `ruleCode` and same email/IP was already created in the last 10 minutes, no new alert is created. This prevents flooding the alerts table when repeated attacks happen.

---

## Risk Levels

After every login attempt, `RiskService.updateRisk(user)` counts failed attempts for that email in the last 24 hours and assigns:

| Failures (24h) | Level | Meaning |
|---|---|---|
| 0 to 2 | LOW | Normal activity |
| 3 to 5 | MEDIUM | Unusual — monitor |
| 6+ | HIGH | Suspicious — investigate |

The risk level is stored on the `users` table and shown in the admin user list and `GET /api/auth/me`.

---

## Other Security Protections

### Password Hashing (BCrypt)
- All passwords are hashed with `BCryptPasswordEncoder` before storage
- The plain-text password is used only during registration (to hash it) and login (to compare with `matches()`)
- It is never stored, logged, or returned in any response
- BCrypt is slow by design (10 rounds), making brute-force of stolen hashes impractical

### Password Strength Rule
New passwords must be at least 8 characters long, contain at least one letter, and at least one digit. Weak passwords return `400 Bad Request`.

### SQL Injection Prevention
All database queries use Spring Data JPA methods or JPQL with named parameters (`:email`, `:ip`, etc.). Hibernate compiles the query structure before attaching user values — user input is always a parameter, never SQL code. String concatenation into queries is strictly forbidden.

### Input Validation
Every request body uses `@Valid` with `@NotBlank`, `@Email`, and `@Size`. Invalid input is rejected before the controller method runs. Validation errors return `400` with a list of field-level messages.

### Basic XSS Check
`fullName` is checked for `<` and `>` characters during registration. If found, the request is rejected with `400`. (A production app would use a proper HTML sanitizer library.)

### No Sensitive Data in Responses
DTOs (Data Transfer Objects) are separate from entities. `passwordHash` never appears in any DTO. `@JsonInclude(NON_NULL)` omits null fields.

### Generic Error Messages
The `GlobalExceptionHandler` catches all exceptions and returns a standard `ApiError` body. Stack traces, SQL error text, and internal class names are NEVER sent to the client. The real error is logged server-side.

### User Enumeration Prevention
Wrong email and wrong password both return exactly `401 "Invalid email or password"` — same HTTP status, same message. Attackers cannot distinguish between "email doesn't exist" and "wrong password."

### Registration Cannot Create Admins
`UserService.register()` explicitly rejects `role=ADMIN` with a `400` error. Admin accounts are created only via `DataSeeder` (which runs on startup in dev/test profiles).

---

## Honest Limitations

| Limitation | Impact | Mitigation |
|---|---|---|
| Sessions are lost on server restart | All logged-in users are logged out when the app restarts | Use Redis session store for production |
| No MFA | Accounts can be compromised with just a password | Add TOTP/HOTP as a second factor |
| No HTTPS configured | Traffic is unencrypted in transit | Configure TLS (via reverse proxy or Spring's SSL support) |
| IP from `getRemoteAddr()` | May be the proxy's IP, not the user's real IP, when behind a load balancer | Configure trusted proxy IPs and use `X-Forwarded-For` header carefully |
| No real account enumeration resistance at registration | `POST /api/auth/register` with a taken email returns `409` — attackers can test which emails are registered | Use email-based confirmation flow instead of immediate error |
| Lock is per-account, not per-IP | Distributed brute-force (many IPs, one account) won't trigger the lock | Add per-IP rate limiting with Redis |
| Rule B is advisory only | A flagged IP can keep sending requests | Add automatic IP-level rate limiting or captcha |
| No audit of admin actions | Admin unlocks and alert resolves are not logged | Add an `admin_audit_log` table |
