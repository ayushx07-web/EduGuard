# EduGuard API Reference

All endpoints return JSON. Errors use the standard `ApiError` body (see Error Format below).

**Base URL:** `http://localhost:8080/api`  
**Session:** Login sets a `JSESSIONID` cookie. Swagger UI and Postman keep it automatically.

---

## Error Format

```json
{
  "timestamp": "2026-01-01T10:00:00",
  "status": 400,
  "error": "Bad Request",
  "message": "Readable message",
  "path": "/api/auth/register",
  "fieldErrors": [
    { "field": "email", "message": "must be a valid email address" }
  ]
}
```

`fieldErrors` is only present for validation failures (400).

---

## Health

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/ping` | Public | Health check |

**GET /api/ping**
```
Response 200:
{ "status": "ok" }
```

---

## Auth Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/api/auth/register` | Public | Register STUDENT or TEACHER |
| POST | `/api/auth/login` | Public | Login, starts session |
| POST | `/api/auth/logout` | Logged in | Invalidate session |
| GET | `/api/auth/me` | Logged in | Get own profile |

---

### POST /api/auth/register

**Request body:**
```json
{
  "fullName": "Alice Smith",
  "email": "alice@example.com",
  "password": "Password1",
  "role": "STUDENT"
}
```

**Rules:** `role` must be `STUDENT` or `TEACHER`. Password ≥ 8 chars with at least 1 letter and 1 digit.

**Response 201:**
```json
{
  "id": 1,
  "fullName": "Alice Smith",
  "email": "alice@example.com",
  "role": "STUDENT"
}
```

**Errors:** `400` bad input / weak password / ADMIN role, `409` email already registered

---

### POST /api/auth/login

**Request body:**
```json
{
  "email": "alice@example.com",
  "password": "Password1"
}
```

**Response 200:**
```json
{
  "id": 1,
  "fullName": "Alice Smith",
  "email": "alice@example.com",
  "role": "STUDENT"
}
```

**Errors:** `401 "Invalid email or password"` (same message for wrong email and wrong password — prevents user enumeration)

---

### POST /api/auth/logout

No body required. Must be logged in.

**Response 200:**
```json
{ "message": "Logged out successfully" }
```

---

### GET /api/auth/me

**Response 200:**
```json
{
  "id": 1,
  "fullName": "Alice Smith",
  "email": "alice@example.com",
  "role": "STUDENT",
  "riskLevel": "LOW",
  "lastLoginAt": "2026-01-01T10:00:00",
  "lastLoginIp": "127.0.0.1",
  "createdAt": "2025-12-01T09:00:00"
}
```

**Errors:** `401` not logged in

---

## My History

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/api/me/login-history` | Logged in | Your last 10 login attempts |

### GET /api/me/login-history

**Response 200:**
```json
[
  {
    "attemptTime": "2026-01-01T10:00:00",
    "ipAddress": "127.0.0.1",
    "success": true,
    "reason": "OK"
  },
  {
    "attemptTime": "2026-01-01T09:55:00",
    "ipAddress": "10.0.0.5",
    "success": false,
    "reason": "WRONG_PASSWORD"
  }
]
```

**Reason values:** `OK`, `WRONG_PASSWORD`, `UNKNOWN_EMAIL`, `ACCOUNT_LOCKED`

---

## Admin Endpoints

All require login as `ADMIN`. Return `401` if not logged in, `403` if not admin.

| Method | Path | Description |
|---|---|---|
| GET | `/api/admin/users` | List users with filters |
| POST | `/api/admin/users/{id}/unlock` | Unlock an account |
| GET | `/api/admin/login-logs` | List login logs |
| GET | `/api/admin/login-logs/export` | Export logs as CSV |
| GET | `/api/admin/alerts` | List alerts |
| PUT | `/api/admin/alerts/{id}/resolve` | Resolve an alert |
| GET | `/api/admin/summary` | Security summary report |

---

### GET /api/admin/users

**Query params (all optional):**
- `role` — `STUDENT`, `TEACHER`, or `ADMIN`
- `locked` — `true` or `false`
- `riskLevel` — `LOW`, `MEDIUM`, or `HIGH`
- `page` — page number (default 0)
- `size` — page size (default 10, max 50)

**Response 200:**
```json
{
  "content": [
    {
      "id": 1,
      "email": "alice@example.com",
      "fullName": "Alice Smith",
      "role": "STUDENT",
      "locked": false,
      "riskLevel": "LOW",
      "lastLoginAt": "2026-01-01T10:00:00"
    }
  ],
  "totalElements": 6,
  "totalPages": 1,
  "number": 0,
  "size": 10
}
```

---

### POST /api/admin/users/{id}/unlock

**Response 200:**
```json
{ "message": "User unlocked successfully" }
```

**Errors:** `404` user not found

---

### GET /api/admin/login-logs

**Query params (all optional):**
- `email` — filter by email
- `success` — `true` or `false`
- `from` — ISO datetime e.g. `2026-01-01T00:00:00`
- `to` — ISO datetime
- `page`, `size`

**Response 200:**
```json
{
  "content": [
    {
      "id": 42,
      "userEmail": "alice@example.com",
      "ipAddress": "127.0.0.1",
      "success": false,
      "reason": "WRONG_PASSWORD",
      "attemptTime": "2026-01-01T09:55:00"
    }
  ],
  "totalElements": 100,
  "totalPages": 10,
  "number": 0,
  "size": 10
}
```

---

### GET /api/admin/login-logs/export

Returns a CSV file (up to 500 rows). Same query params as login-logs (excluding pagination).

**Response 200** (`Content-Disposition: attachment; filename=login_logs.csv`):
```
ID,UserEmail,IpAddress,Success,Reason,AttemptTime
42,alice@example.com,127.0.0.1,false,WRONG_PASSWORD,2026-01-01T09:55:00
```

---

### GET /api/admin/alerts

**Query params:**
- `status` — `OPEN` or `RESOLVED` (optional)
- `page`, `size`

**Response 200:**
```json
{
  "content": [
    {
      "id": 5,
      "userEmail": "alice@example.com",
      "ipAddress": null,
      "ruleCode": "BRUTE_FORCE",
      "message": "Brute force detected: 3 failed login attempts for alice@example.com in the last 5 minutes",
      "status": "OPEN",
      "createdAt": "2026-01-01T10:00:00"
    }
  ]
}
```

**Rule codes:** `BRUTE_FORCE`, `SUSPICIOUS_IP`, `NEW_IP_LOGIN`

---

### PUT /api/admin/alerts/{id}/resolve

**Response 200:**
```json
{ "message": "Alert resolved successfully" }
```

**Errors:** `404` alert not found, `409` already resolved

---

### GET /api/admin/summary

**Query param:** `hours` (default 24, min 1, max 168)

**Response 200:**
```json
{
  "periodHours": 24,
  "totalAttempts": 85,
  "failedAttempts": 14,
  "successfulLogins": 71,
  "lockedAccounts": 2,
  "openAlerts": 3,
  "topFailingIps": [
    { "ip": "192.168.1.5", "failedCount": 9 }
  ],
  "highRiskUsers": ["alice@example.com"],
  "summaryText": "In the last 24 hours there were 85 login attempts, 14 of them failed. 2 account(s) are locked. The most suspicious IP was 192.168.1.5 with 9 failed attempts. 3 alert(s) are still open.",
  "recommendations": [
    "Ask the affected users to change their passwords.",
    "Consider blocking the flagged IP at the network level."
  ]
}
```
