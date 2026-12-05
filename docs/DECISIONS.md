# EduGuard Decisions Log

> Every significant design choice is recorded here with the reason. This document is for future developers who ask "why did you do it this way?"

---

## 1. `ddl-auto: update` in dev (not Flyway)

**Decision:** Use Hibernate's `ddl-auto: update` in the dev profile to automatically create/alter tables.

**Reason:** Flyway migration scripts add setup overhead for a lightweight project. `ddl-auto: update` lets you iterate quickly during development without writing SQL for every change.

**Production note:** A real company would use **Flyway** (or Liquibase) for all schema changes. Migration scripts are version-controlled, reviewable in pull requests, can be rolled back, and guarantee the exact same schema in every environment (dev, staging, prod). The `docs/schema.sql` file serves as the reference for the database team.

---

## 2. HttpSession instead of JWT

**Decision:** Store the authenticated user's `userId` and `role` in an HTTP session (cookie-based).

**Reason:** Sessions are conceptually simple — a server-side map of `sessionId → {userId, role}` — making the authentication flow straightforward without extra token cryptography. JWT (JSON Web Token) requires understanding base64, HMAC signatures, token expiry, refresh tokens, and secure storage on the client. It also makes "logout" tricky (you can't truly invalidate a JWT without a server-side blacklist).

**Trade-off:** Sessions require server-side storage (memory by default), so they don't scale horizontally without a shared session store (e.g., Redis). JWT is better for distributed systems.

**Comment in code:** "A real production app would use Spring Security; this keeps the flow easy to follow."

---

## 3. `spring-security-crypto` only (not `spring-boot-starter-security`)

**Decision:** Import only the `org.springframework.security:spring-security-crypto` sub-library for BCrypt, not the full `spring-boot-starter-security`.

**Reason:** `spring-boot-starter-security` auto-configures a full security filter chain, generates a random password on startup, and blocks all endpoints unless configured. Keeping authentication explicit in controllers and services makes the request flow transparent and easy to follow. The crypto library gives us just `BCryptPasswordEncoder` without any auto-configuration side effects.

---

## 4. No Docker, Redis, Scheduler, or Flyway

**Decision:** Exclude external infrastructure dependencies.

**Reason:** Excluding these keeps setup simple so the project runs directly with just JDK 17 and MySQL 8.

---

## 5. ADMIN accounts are never locked

**Decision:** When `checkBruteForce()` detects brute-forcing on an ADMIN account, it creates the alert but does NOT lock the account.

**Reason:** If the only ADMIN account is locked, there is no way to unlock it — only an admin can call `POST /api/admin/users/{id}/unlock`. This would leave the system in an unrecoverable state. The alert still notifies admins that someone is attacking the account.

---

## 6. Same error message for wrong email and wrong password

**Decision:** `401 "Invalid email or password"` is returned for both `UNKNOWN_EMAIL` and `WRONG_PASSWORD` cases.

**Reason:** This prevents **user enumeration**. If the app returned "Email not found" vs. "Wrong password," an attacker could probe which emails are registered (e.g., by running a list of known emails through the login endpoint). By using the same message, the attacker learns nothing.

---

## 7. No foreign key from `login_log.userEmail` to `users.email`

**Decision:** `login_log.userEmail` is a plain VARCHAR column, not a foreign key.

**Reason:** Login attempts can use email addresses that don't exist in the users table (the `UNKNOWN_EMAIL` case). A foreign key would prevent saving those rows. The audit trail must be complete — even failed attempts with nonexistent emails must be recorded.

---

## 8. `@Transactional` and `saveAndFlush` in `AuthService.login`

**Decision:** Use `saveAndFlush` (not just `save`) when persisting the login log entry in `AuthService.login`.

**Reason:** The `login` method is `@Transactional`. After calling `saveAndFlush`, the log row is flushed to the database connection immediately. This ensures that the subsequent `AlertService` and `RiskService` count queries can see the new row within the same transaction, even before the transaction commits.

---

## 9. Pagination capped at 50

**Decision:** All paginated admin endpoints cap `size` at 50 (`Math.min(size, 50)`).

**Reason:** Allowing arbitrary page sizes could allow a client to request thousands of rows in one request, causing memory pressure and slow response times. 50 rows is enough to be useful while preventing abuse.

---

## 10. `ClientIp.getFrom()` uses `getRemoteAddr()`

**Decision:** Get the client IP from `request.getRemoteAddr()`.

**Reason:** Trusting the `X-Forwarded-For` header without configuring trusted proxies is a security risk — any client can send a fake header. `getRemoteAddr()` always gives the direct connection IP. For production behind a load balancer, you would configure Spring Boot to trust specific proxy IPs and use the forwarded header.
