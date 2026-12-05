# EduGuard

A simple, secure backend REST API for an education app. Students and teachers register and log in. Every login attempt is recorded in a database. The system automatically detects suspicious behavior, locks accounts, raises alerts, and lets an admin monitor security.

Built with **plain Spring Boot** — clean layered architecture, no Spring Security starter, no JWT, and no external infrastructure dependencies.

---

## Features

- **User registration** (STUDENT or TEACHER) with BCrypt password hashing
- **Login** with HTTP session, password verification, and login attempt logging
- **Account lockout** after 3 wrong passwords in 5 minutes (auto-unlocks after 15 min)
- **Security rule detection:**
  - `BRUTE_FORCE` — too many wrong passwords for one account
  - `SUSPICIOUS_IP` — one IP trying many different accounts
  - `NEW_IP_LOGIN` — successful login from an unknown IP
- **Risk level** per user: LOW / MEDIUM / HIGH based on 24-hour failure count
- **Admin dashboard:** view users, login logs, alerts; unlock accounts; resolve alerts
- **Security summary report** with plain-English analysis and recommendations
- **CSV log export** with formula-injection protection
- **Swagger UI** at `/swagger-ui.html`

---

## Tech Stack

| Component | Technology |
|---|---|
| Language | Java 17 |
| Framework | Spring Boot 3.3.6 |
| Build | Maven (Maven Wrapper included) |
| Web | spring-boot-starter-web |
| Validation | spring-boot-starter-validation |
| Database (dev) | MySQL 8 |
| Database (test) | H2 in-memory |
| ORM | Spring Data JPA / Hibernate |
| Password hashing | spring-security-crypto (BCrypt only) |
| API docs | springdoc-openapi 2.6.0 (Swagger UI) |
| Boilerplate | Lombok |
| Testing | JUnit 5, MockMvc |

---

## Prerequisites

- **JDK 17** or later (tested with JDK 22)
- **MySQL 8** running on `localhost:3306` (for `dev` profile only)
- **Maven** (or use the included `mvnw` / `mvnw.cmd` wrapper)

---

## Run the Application

### 1. Create the MySQL database

```sql
CREATE DATABASE eduguard_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

### 2. Set up environment variables

```bash
# Copy the example file and edit it:
cp .env.example .env
```

Edit `.env`:
```
DB_USER=root
DB_PASSWORD=your_mysql_password
```

### 3. Set environment variables in your shell

**Windows (PowerShell):**
```powershell
$env:DB_USER = "root"
$env:DB_PASSWORD = "root"
```

**Linux / macOS:**
```bash
export DB_USER=root
export DB_PASSWORD=root
```

### 4. Start the application (dev profile)

```bash
# Windows:
mvnw.cmd spring-boot:run -Dspring-boot.run.profiles=dev

# Linux/macOS:
./mvnw spring-boot:run -Dspring-boot.run.profiles=dev
```

The app starts on **http://localhost:8080**.

### 5. Open Swagger UI

[http://localhost:8080/swagger-ui.html](http://localhost:8080/swagger-ui.html)

> **Tip:** After calling `POST /api/auth/login` in Swagger UI, the session cookie is kept automatically. All subsequent calls will be authenticated.

---

## Dev Login Credentials

> ⚠️ These are for development and testing only. Never use in production.

| Email | Password | Role |
|---|---|---|
| admin@eduguard.local | Password@123 | ADMIN |
| teacher1@eduguard.local | Password@123 | TEACHER |
| teacher2@eduguard.local | Password@123 | TEACHER |
| student1@eduguard.local | Password@123 | STUDENT |
| student2@eduguard.local | Password@123 | STUDENT |
| student3@eduguard.local | Password@123 | STUDENT |

Passwords are hashed with BCrypt in the `DataSeeder`. The plain text `Password@123` is never stored.

---

## Run Tests

Tests use H2 in-memory database — no MySQL needed.

```bash
# Windows:
mvnw.cmd clean verify

# Linux/macOS:
./mvnw clean verify
```

Expected: **28 tests, 0 failures, 0 errors**.

---

## Project Structure

```
eduguard/
├── pom.xml
├── mvnw, mvnw.cmd, .mvn/
├── .gitignore
├── .env.example
├── README.md
├── docs/
│   ├── API.md                  ← All endpoints with examples
│   ├── DATABASE.md             ← ER diagram + data dictionary
│   ├── SECURITY_RULES.md       ← Rules A/B/C, protections, limitations
│   ├── TEST_PLAN.md            ← Test case table
│   ├── DECISIONS.md            ← Design decision log
│   └── schema.sql              ← MySQL CREATE TABLE statements
├── postman/
│   └── EduGuard.postman_collection.json
└── src/
    ├── main/java/com/eduguard/
    │   ├── EduGuardApplication.java
    │   ├── config/        (OpenApiConfig, DataSeeder, PasswordConfig)
    │   ├── user/          (User, Role, RiskLevel, UserRepository, UserService, DTOs)
    │   ├── auth/          (AuthController, AuthService, SessionHelper, DTOs)
    │   ├── log/           (LoginLog, LoginLogRepository, LoginLogService, MyHistoryController)
    │   ├── alert/         (Alert, AlertStatus, AlertRepository, AlertService, AlertDto)
    │   ├── risk/          (RiskService)
    │   ├── admin/         (AdminController, AdminService, AdminUserDto, AdminLogDto, SummaryDto)
    │   └── common/        (ApiError, GlobalExceptionHandler, exceptions, ClientIp, PingController)
    ├── main/resources/
    │   ├── application.yml
    │   └── application-dev.yml
    └── test/
        ├── java/com/eduguard/EduGuardApplicationTests.java
        └── resources/application-test.yml
```

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `DB_USER` | root | MySQL username |
| `DB_PASSWORD` | root | MySQL password |

---

## Known Limitations

- Sessions are stored in memory — restarting the server logs everyone out
- No HTTPS configured — TLS should be set up via reverse proxy in production
- IP detection uses `getRemoteAddr()` — may be a proxy IP behind a load balancer
- No MFA, no email alerts, no real-time blocking at the network level
- `ddl-auto: update` is dev-only — use Flyway for production migrations
