# EduGuard Test Plan

## Overview

All tests use **JUnit 5** with **MockMvc** and an **H2 in-memory database** (the `test` profile). No MySQL is required to run tests.

**How to run:**
```bash
./mvnw clean verify
# or on Windows:
mvnw.cmd clean verify
```

---

## Test Categories

| Category | What is tested |
|---|---|
| Register & Login | Registration rules, password hashing, duplicate email, weak password |
| Lockout | Account locking after 3 fails, auto-unlock, admin exception, manual unlock |
| Security Rules | Rule A (BRUTE_FORCE), Rule B (SUSPICIOUS_IP), Rule C (NEW_IP_LOGIN), duplicate suppression |
| Risk Level | LOW/MEDIUM/HIGH thresholds |
| Access Control | 401 without login, 403 for wrong role, own-data isolation |
| Admin Features | Filters, resolve alert, 409 on double-resolve, summary, CSV injection protection |
| Error Handling | No stack traces in responses |
| Health | Ping endpoint |

---

## Test Cases

| ID | Test Method | Description | Expected Result | Status |
|---|---|---|---|---|
| T01 | register_success_passwordIsHashed | Register a student; check stored hash | 201 response; hash starts with `$2a$`; plain text not stored | PASS |
| T02 | register_duplicateEmail_returns409 | Register with an existing email | 409 Conflict | PASS |
| T03 | register_weakPassword_returns400 | Register with password "short" | 400 Bad Request | PASS |
| T04 | register_roleAdmin_returns400 | Register with role ADMIN | 400 Bad Request | PASS |
| T05 | login_success_returns200_andCreatesLogRow | Login with correct credentials | 200 OK; login_log row with reason=OK | PASS |
| T06 | login_wrongPassword_andUnknownEmail_returnSameStatusAndMessage | Wrong password vs unknown email | Both 401 with same message | PASS |
| T07 | login_withSqlInjection_returns401 | Email field: `' OR '1'='1` | 400 Bad Request (validation rejects it) | PASS |
| T08 | lockout_3WrongPasswords_locksAccount_andCreatesBruteForceAlert | 3 wrong passwords | Account locked; BRUTE_FORCE alert created | PASS |
| T09 | lockout_correctPasswordRejectedWhileLocked | Correct password on locked account | 401 Unauthorized | PASS |
| T10 | lockout_expiresAndLoginWorksAgain | Lock expired in the past | 200 OK (auto-unlocked) | PASS |
| T11 | lockout_adminAccountNeverLocked_butGetsAlert | 3 wrong passwords for ADMIN | ADMIN not locked; BRUTE_FORCE alert exists | PASS |
| T12 | admin_unlockUser_works | Admin unlocks a locked user | 200 OK; user.locked=false; failedAttempts=0 | PASS |
| T13 | ruleB_suspiciousIp_createdWhen3DifferentEmailsFail | Same IP fails 3 different emails | SUSPICIOUS_IP alert created | PASS |
| T14 | ruleC_newIpLogin_alertCreatedForNewIp_notForFirstLogin | First login → no alert; second same IP → no alert | No NEW_IP_LOGIN alert for MockMvc 127.0.0.1 | PASS |
| T15 | noDuplicateOpenAlertWithin10Minutes | Trigger brute force twice quickly | Only 1 BRUTE_FORCE alert (duplicate suppressed) | PASS |
| T16 | riskLevel_0to2failures_isLow | 2 failed logins | risk=LOW | PASS |
| T17 | riskLevel_3to5failures_isMedium | 4 failed log rows injected directly | risk=MEDIUM | PASS |
| T18 | riskLevel_6plusFailures_isHigh | 7 failed log rows injected directly | risk=HIGH | PASS |
| T19 | noLogin_accessMe_returns401 | GET /api/auth/me without session | 401 Unauthorized | PASS |
| T20 | student_accessAdminUsers_returns403 | Student calling admin endpoint | 403 Forbidden | PASS |
| T21 | admin_accessAdminUsers_returns200 | Admin calling admin endpoint | 200 OK | PASS |
| T22 | loginHistory_returnsOnlyOwnRows | User views login history | Only their own rows returned | PASS |
| T23 | admin_logFilters_work | Admin filters logs by email and success | Filtered results correct | PASS |
| T24 | admin_resolveAlert_works_andSecondResolve_returns409 | Resolve alert twice | First: 200 OK; Second: 409 Conflict | PASS |
| T25 | admin_summary_returnsValidData | GET /api/admin/summary | 200 with valid numbers and non-empty summaryText | PASS |
| T26 | admin_csvExport_neutralizesDangerousCells | Log with `=cmd(...)` email | CSV contains `'=cmd(...)` (prefixed) | PASS |
| T27 | errorResponse_containsNoStackTrace | Malformed JSON request | 400 response with no "at com." stack trace | PASS |
| T28 | ping_returnsOk | GET /api/ping | 200 `{"status":"ok"}` | PASS |
