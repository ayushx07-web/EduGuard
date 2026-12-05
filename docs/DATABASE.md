# EduGuard Database Documentation

## ER Diagram

```mermaid
erDiagram
    users {
        BIGINT id PK
        VARCHAR email UK
        VARCHAR fullName
        VARCHAR passwordHash
        VARCHAR role
        INT failedAttempts
        BOOLEAN locked
        DATETIME lockedUntil
        VARCHAR riskLevel
        DATETIME lastLoginAt
        VARCHAR lastLoginIp
        DATETIME createdAt
    }

    login_log {
        BIGINT id PK
        VARCHAR userEmail
        VARCHAR ipAddress
        BOOLEAN success
        VARCHAR reason
        DATETIME attemptTime
    }

    alerts {
        BIGINT id PK
        VARCHAR userEmail
        VARCHAR ipAddress
        VARCHAR ruleCode
        TEXT message
        VARCHAR status
        DATETIME createdAt
    }

    users ||--o{ login_log : "has attempts (by email)"
    users ||--o{ alerts : "has alerts (by email)"
```

> Note: `login_log.userEmail` and `alerts.userEmail` are plain string columns (not foreign keys). This is intentional — login attempts may use emails that don't exist in the users table (UNKNOWN_EMAIL). Using a string column keeps the audit trail complete.

---

## Table: users

| Column | Type | Nullable | Description |
|---|---|---|---|
| id | BIGINT | No | Auto-increment primary key |
| email | VARCHAR(255) | No | Unique. Used as the login username. |
| fullName | VARCHAR(255) | No | Display name. |
| passwordHash | VARCHAR(255) | No | BCrypt hash of the password. NEVER returned in API responses. |
| role | VARCHAR(50) | No | Enum: `STUDENT`, `TEACHER`, `ADMIN` |
| failedAttempts | INT | No | Consecutive wrong-password count since last success. Reset to 0 on success. |
| locked | BOOLEAN | No | True if the account is currently locked. Default false. |
| lockedUntil | DATETIME | Yes | When the lock expires. Null if not locked. |
| riskLevel | VARCHAR(50) | No | Enum: `LOW`, `MEDIUM`, `HIGH`. Updated after every login attempt. |
| lastLoginAt | DATETIME | Yes | Timestamp of last successful login. Null if never logged in. |
| lastLoginIp | VARCHAR(100) | Yes | IP of last successful login. Null if never logged in. |
| createdAt | DATETIME | No | Account creation time. Set automatically, never updated. |

---

## Table: login_log

| Column | Type | Nullable | Description |
|---|---|---|---|
| id | BIGINT | No | Auto-increment primary key |
| userEmail | VARCHAR(255) | No | The email address typed in. May not match any user (UNKNOWN_EMAIL case). |
| ipAddress | VARCHAR(100) | No | IP address of the client. From `request.getRemoteAddr()`. |
| success | BOOLEAN | No | True if login succeeded, false if it failed for any reason. |
| reason | VARCHAR(50) | No | Why it succeeded or failed: `OK`, `WRONG_PASSWORD`, `UNKNOWN_EMAIL`, `ACCOUNT_LOCKED` |
| attemptTime | DATETIME | No | When the attempt happened. Set automatically, never updated. |

---

## Table: alerts

| Column | Type | Nullable | Description |
|---|---|---|---|
| id | BIGINT | No | Auto-increment primary key |
| userEmail | VARCHAR(255) | Yes | The user this alert is about. Null for IP-only alerts. |
| ipAddress | VARCHAR(100) | Yes | The suspicious IP. Null for user-only alerts. |
| ruleCode | VARCHAR(50) | No | Which rule triggered: `BRUTE_FORCE`, `SUSPICIOUS_IP`, `NEW_IP_LOGIN` |
| message | TEXT | No | Human-readable description of what happened. |
| status | VARCHAR(50) | No | `OPEN` (needs attention) or `RESOLVED` (admin handled it) |
| createdAt | DATETIME | No | When the alert was created. Set automatically. |

---

## Notes for the Database Team

### Naming Conventions
- Table names: lowercase with underscores (`login_log`, not `LoginLog`)
- Column names: camelCase in Java entity, stored as-is by Hibernate (`fullName`, `passwordHash`, etc.)
- Primary keys: always `id` (BIGINT, AUTO_INCREMENT)

### Timestamps
- All timestamps use `DATETIME` stored in UTC
- `createdAt` / `attemptTime` are set automatically via `@PrePersist` — never set manually
- `lockedUntil` and `lastLoginAt` are nullable

### login_log Is Append-Only
The application code **never** runs `UPDATE` or `DELETE` on the `login_log` table.
- In production, enforce this with database-level permissions: grant only `INSERT` and `SELECT` to the application user for this table
- This guarantees a complete, tamper-evident audit trail
- Suggested retention: 90 days. Rows older than 90 days can be archived to cold storage and deleted from the live table.

### Schema Management
The dev profile uses `ddl-auto: update` for convenience. **Do not use this in production.** Migrate to Flyway with explicit SQL migration scripts so schema changes are version-controlled, reviewable, and repeatable.

### Suggested Indexes (not yet created)
```sql
-- Speeds up login lookup (most common query)
CREATE INDEX idx_users_email ON users (email);

-- Speeds up brute-force rule check
CREATE INDEX idx_login_log_email_time ON login_log (userEmail, attemptTime);

-- Speeds up suspicious-IP rule check
CREATE INDEX idx_login_log_ip_time ON login_log (ipAddress, attemptTime);

-- Speeds up admin user list filters
CREATE INDEX idx_users_risk_level ON users (riskLevel);
```
