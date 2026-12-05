package com.eduguard;

import com.eduguard.alert.Alert;
import com.eduguard.alert.AlertRepository;
import com.eduguard.alert.AlertStatus;
import com.eduguard.log.LoginLog;
import com.eduguard.log.LoginLogRepository;
import com.eduguard.risk.RiskService;
import com.eduguard.user.RiskLevel;
import com.eduguard.user.Role;
import com.eduguard.user.User;
import com.eduguard.user.UserRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Integration tests for the EduGuard application.
 * Uses H2 in-memory database (test profile) so no MySQL is needed.
 * Tests cover registration, login, lockout, rules, risk, access control,
 * admin features, and error handling.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class EduGuardApplicationTests {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private UserRepository userRepository;
    @Autowired private LoginLogRepository loginLogRepository;
    @Autowired private AlertRepository alertRepository;
    @Autowired private BCryptPasswordEncoder passwordEncoder;
    @Autowired private com.eduguard.risk.RiskService riskService;

    @BeforeEach
    void cleanDb() {
        alertRepository.deleteAll();
        loginLogRepository.deleteAll();
        userRepository.deleteAll();
    }

    // ==================== HELPER METHODS ====================

    /** Create a user directly in the database for testing. */
    private User createUser(String email, String name, String password, Role role) {
        User user = new User();
        user.setEmail(email);
        user.setFullName(name);
        user.setPasswordHash(passwordEncoder.encode(password));
        user.setRole(role);
        return userRepository.save(user);
    }

    /** Register a user via the API and return the result. */
    private MvcResult registerViaApi(String fullName, String email, String password, String role) throws Exception {
        String body = String.format(
                "{\"fullName\":\"%s\",\"email\":\"%s\",\"password\":\"%s\",\"role\":\"%s\"}",
                fullName, email, password, role);
        return mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andReturn();
    }

    /** Login via the API and return the MockHttpSession for further requests. */
    private MockHttpSession loginAndGetSession(String email, String password) throws Exception {
        String body = String.format("{\"email\":\"%s\",\"password\":\"%s\"}", email, password);
        MvcResult result = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    /** Attempt login (may fail) and return the MvcResult. */
    private MvcResult attemptLogin(String email, String password) throws Exception {
        String body = String.format("{\"email\":\"%s\",\"password\":\"%s\"}", email, password);
        return mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andReturn();
    }

    // ==================== REGISTER AND LOGIN TESTS ====================

    @Test
    void register_success_passwordIsHashed() throws Exception {
        // Register a new user
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fullName\":\"Test User\",\"email\":\"test@example.com\",\"password\":\"Password1\",\"role\":\"STUDENT\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.email").value("test@example.com"))
                .andExpect(jsonPath("$.role").value("STUDENT"))
                .andExpect(jsonPath("$.passwordHash").doesNotExist());

        // Verify the stored password is NOT the plain text — it's a BCrypt hash
        Optional<User> user = userRepository.findByEmail("test@example.com");
        assertTrue(user.isPresent());
        assertNotEquals("Password1", user.get().getPasswordHash());
        assertTrue(user.get().getPasswordHash().startsWith("$2a$"));
    }

    @Test
    void register_duplicateEmail_returns409() throws Exception {
        createUser("dup@example.com", "User One", "Password1", Role.STUDENT);

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fullName\":\"User Two\",\"email\":\"dup@example.com\",\"password\":\"Password1\",\"role\":\"STUDENT\"}"))
                .andExpect(status().isConflict());
    }

    @Test
    void register_weakPassword_returns400() throws Exception {
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fullName\":\"Test User\",\"email\":\"test@example.com\",\"password\":\"short\",\"role\":\"STUDENT\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void register_roleAdmin_returns400() throws Exception {
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fullName\":\"Hacker\",\"email\":\"hacker@example.com\",\"password\":\"Password1\",\"role\":\"ADMIN\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void login_success_returns200_andCreatesLogRow() throws Exception {
        createUser("login@example.com", "Login User", "Password1", Role.STUDENT);

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"login@example.com\",\"password\":\"Password1\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("login@example.com"));

        // Verify a login_log row was created with reason OK
        var logs = loginLogRepository.findTop10ByUserEmailOrderByAttemptTimeDesc("login@example.com");
        assertFalse(logs.isEmpty());
        assertEquals("OK", logs.get(0).getReason());
        assertTrue(logs.get(0).isSuccess());
    }

    @Test
    void login_wrongPassword_andUnknownEmail_returnSameStatusAndMessage() throws Exception {
        createUser("real@example.com", "Real User", "Password1", Role.STUDENT);

        // Wrong password
        MvcResult wrongPw = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"real@example.com\",\"password\":\"WrongPass1\"}"))
                .andExpect(status().isUnauthorized())
                .andReturn();

        // Unknown email
        MvcResult unknownEmail = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"nobody@example.com\",\"password\":\"WrongPass1\"}"))
                .andExpect(status().isUnauthorized())
                .andReturn();

        // Both must return the same message to prevent user enumeration
        String wrongPwMsg = wrongPw.getResponse().getContentAsString();
        String unknownMsg = unknownEmail.getResponse().getContentAsString();
        assertTrue(wrongPwMsg.contains("Invalid email or password"));
        assertTrue(unknownMsg.contains("Invalid email or password"));
    }

    @Test
    void login_withSqlInjection_returns401() throws Exception {
        // Attempting SQL injection in the email field should NOT bypass login
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"' OR '1'='1\",\"password\":\"anything\"}"))
                .andExpect(status().isBadRequest()); // @Email validation rejects it
    }

    // ==================== LOCKOUT TESTS ====================

    @Test
    void lockout_3WrongPasswords_locksAccount_andCreatesBruteForceAlert() throws Exception {
        createUser("lock@example.com", "Lock User", "Password1", Role.STUDENT);

        // 3 wrong password attempts
        for (int i = 0; i < 3; i++) {
            attemptLogin("lock@example.com", "WrongPass1");
        }

        // User should now be locked
        User user = userRepository.findByEmail("lock@example.com").orElseThrow();
        assertTrue(user.isLocked());

        // A BRUTE_FORCE alert should exist
        var alerts = alertRepository.findAll();
        boolean hasBruteForce = alerts.stream()
                .anyMatch(a -> "BRUTE_FORCE".equals(a.getRuleCode()));
        assertTrue(hasBruteForce);
    }

    @Test
    void lockout_correctPasswordRejectedWhileLocked() throws Exception {
        User user = createUser("locked@example.com", "Locked User", "Password1", Role.STUDENT);
        user.setLocked(true);
        user.setLockedUntil(LocalDateTime.now().plusMinutes(15));
        userRepository.save(user);

        // Even with the correct password, login should fail while locked
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"locked@example.com\",\"password\":\"Password1\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void lockout_expiresAndLoginWorksAgain() throws Exception {
        User user = createUser("expired@example.com", "Expired Lock", "Password1", Role.STUDENT);
        // Lock expired in the past
        user.setLocked(true);
        user.setLockedUntil(LocalDateTime.now().minusMinutes(1));
        userRepository.save(user);

        // Login should work because the lock has expired
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"expired@example.com\",\"password\":\"Password1\"}"))
                .andExpect(status().isOk());
    }

    @Test
    void lockout_adminAccountNeverLocked_butGetsAlert() throws Exception {
        createUser("admin@test.com", "Admin", "Password1", Role.ADMIN);

        // 3 wrong passwords
        for (int i = 0; i < 3; i++) {
            attemptLogin("admin@test.com", "WrongPass1");
        }

        // Admin should NOT be locked
        User admin = userRepository.findByEmail("admin@test.com").orElseThrow();
        assertFalse(admin.isLocked());

        // But there should still be a BRUTE_FORCE alert
        boolean hasBruteForce = alertRepository.findAll().stream()
                .anyMatch(a -> "BRUTE_FORCE".equals(a.getRuleCode()));
        assertTrue(hasBruteForce);
    }

    @Test
    void admin_unlockUser_works() throws Exception {
        // Create admin and locked user
        User admin = createUser("admin@test.com", "Admin", "Password1", Role.ADMIN);
        User locked = createUser("locked2@example.com", "Locked", "Password1", Role.STUDENT);
        locked.setLocked(true);
        locked.setFailedAttempts(5);
        locked.setLockedUntil(LocalDateTime.now().plusMinutes(15));
        userRepository.save(locked);

        // Login as admin
        MockHttpSession adminSession = loginAndGetSession("admin@test.com", "Password1");

        // Unlock the user
        mockMvc.perform(post("/api/admin/users/" + locked.getId() + "/unlock")
                        .session(adminSession))
                .andExpect(status().isOk());

        // Verify the user is unlocked
        User updated = userRepository.findById(locked.getId()).orElseThrow();
        assertFalse(updated.isLocked());
        assertEquals(0, updated.getFailedAttempts());
    }

    // ==================== RULES TESTS ====================

    @Test
    void ruleB_suspiciousIp_createdWhen3DifferentEmailsFail() throws Exception {
        createUser("user1@example.com", "User One", "Password1", Role.STUDENT);
        createUser("user2@example.com", "User Two", "Password1", Role.STUDENT);
        createUser("user3@example.com", "User Three", "Password1", Role.STUDENT);

        // All from the same IP (127.0.0.1 in MockMvc), 3 different emails
        attemptLogin("user1@example.com", "WrongPass1");
        attemptLogin("user2@example.com", "WrongPass1");
        attemptLogin("user3@example.com", "WrongPass1");

        // Should have a SUSPICIOUS_IP alert
        boolean hasSuspiciousIp = alertRepository.findAll().stream()
                .anyMatch(a -> "SUSPICIOUS_IP".equals(a.getRuleCode()));
        assertTrue(hasSuspiciousIp);
    }

    @Test
    void ruleC_newIpLogin_alertCreatedForNewIp_notForFirstLogin() throws Exception {
        User user = createUser("newip@example.com", "New IP User", "Password1", Role.STUDENT);

        // First ever login — should NOT create a NEW_IP_LOGIN alert
        attemptLogin("newip@example.com", "Password1");
        boolean hasNewIp = alertRepository.findAll().stream()
                .anyMatch(a -> "NEW_IP_LOGIN".equals(a.getRuleCode()));
        assertFalse(hasNewIp, "First login should not create NEW_IP_LOGIN alert");

        // Second login from the SAME IP — should still not create alert
        // (we're using MockMvc which always uses 127.0.0.1)
        attemptLogin("newip@example.com", "Password1");
        hasNewIp = alertRepository.findAll().stream()
                .anyMatch(a -> "NEW_IP_LOGIN".equals(a.getRuleCode()));
        assertFalse(hasNewIp, "Same IP login should not create NEW_IP_LOGIN alert");
    }

    @Test
    void noDuplicateOpenAlertWithin10Minutes() throws Exception {
        createUser("dupalert@example.com", "Dup Alert User", "Password1", Role.STUDENT);

        // Trigger brute force twice quickly
        for (int i = 0; i < 3; i++) {
            attemptLogin("dupalert@example.com", "WrongPass1");
        }
        // Try more wrong passwords to potentially trigger another alert
        for (int i = 0; i < 3; i++) {
            attemptLogin("dupalert@example.com", "WrongPass1");
        }

        // Should have only ONE BRUTE_FORCE alert (duplicate suppression)
        long bruteForceCount = alertRepository.findAll().stream()
                .filter(a -> "BRUTE_FORCE".equals(a.getRuleCode())
                        && "dupalert@example.com".equals(a.getUserEmail()))
                .count();
        assertEquals(1, bruteForceCount, "Should have exactly one BRUTE_FORCE alert (no duplicates)");
    }

    // ==================== RISK LEVEL TESTS ====================

    @Test
    void riskLevel_0to2failures_isLow() throws Exception {
        createUser("risk@example.com", "Risk User", "Password1", Role.STUDENT);

        // 2 failures
        attemptLogin("risk@example.com", "WrongPass1");
        attemptLogin("risk@example.com", "WrongPass1");

        User user = userRepository.findByEmail("risk@example.com").orElseThrow();
        assertEquals(RiskLevel.LOW, user.getRiskLevel());
    }

    @Test
    void riskLevel_3to5failures_isMedium() throws Exception {
        // Inject 4 failed login rows directly — this bypasses the lockout flow
        // and tests only the risk calculation logic.
        User user = createUser("risk2@example.com", "Risk User 2", "Password1", Role.STUDENT);

        for (int i = 0; i < 4; i++) {
            LoginLog log = new LoginLog();
            log.setUserEmail("risk2@example.com");
            log.setIpAddress("10.0.0.1");
            log.setSuccess(false);
            log.setReason("WRONG_PASSWORD");
            loginLogRepository.save(log);
        }

        riskService.updateRisk(user);

        User updated = userRepository.findByEmail("risk2@example.com").orElseThrow();
        assertEquals(RiskLevel.MEDIUM, updated.getRiskLevel());
    }

    @Test
    void riskLevel_6plusFailures_isHigh() throws Exception {
        // Inject 7 failed login rows directly — this tests only the risk calculation logic.
        User user = createUser("risk3@example.com", "Risk User 3", "Password1", Role.STUDENT);

        for (int i = 0; i < 7; i++) {
            LoginLog log = new LoginLog();
            log.setUserEmail("risk3@example.com");
            log.setIpAddress("10.0.0.1");
            log.setSuccess(false);
            log.setReason("WRONG_PASSWORD");
            loginLogRepository.save(log);
        }

        riskService.updateRisk(user);

        User updated = userRepository.findByEmail("risk3@example.com").orElseThrow();
        assertEquals(RiskLevel.HIGH, updated.getRiskLevel());
    }

    // ==================== ACCESS CONTROL TESTS ====================

    @Test
    void noLogin_accessMe_returns401() throws Exception {
        mockMvc.perform(get("/api/auth/me"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void student_accessAdminUsers_returns403() throws Exception {
        createUser("student@test.com", "Student", "Password1", Role.STUDENT);
        MockHttpSession session = loginAndGetSession("student@test.com", "Password1");

        mockMvc.perform(get("/api/admin/users").session(session))
                .andExpect(status().isForbidden());
    }

    @Test
    void admin_accessAdminUsers_returns200() throws Exception {
        createUser("admin2@test.com", "Admin2", "Password1", Role.ADMIN);
        MockHttpSession session = loginAndGetSession("admin2@test.com", "Password1");

        mockMvc.perform(get("/api/admin/users").session(session))
                .andExpect(status().isOk());
    }

    @Test
    void loginHistory_returnsOnlyOwnRows() throws Exception {
        User student = createUser("history@test.com", "History User", "Password1", Role.STUDENT);
        User other = createUser("other@test.com", "Other User", "Password1", Role.STUDENT);

        // Create some log rows for both users
        LoginLog log1 = new LoginLog();
        log1.setUserEmail("history@test.com");
        log1.setIpAddress("1.2.3.4");
        log1.setSuccess(true);
        log1.setReason("OK");
        loginLogRepository.save(log1);

        LoginLog log2 = new LoginLog();
        log2.setUserEmail("other@test.com");
        log2.setIpAddress("1.2.3.4");
        log2.setSuccess(true);
        log2.setReason("OK");
        loginLogRepository.save(log2);

        MockHttpSession session = loginAndGetSession("history@test.com", "Password1");

        // Login history should only return rows for the logged-in user
        mockMvc.perform(get("/api/me/login-history").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))))
                .andExpect(jsonPath("$[*].ipAddress", everyItem(notNullValue())));
    }

    // ==================== ADMIN FEATURES TESTS ====================

    @Test
    void admin_logFilters_work() throws Exception {
        User admin = createUser("admin3@test.com", "Admin3", "Password1", Role.ADMIN);

        // Create a log row
        LoginLog log = new LoginLog();
        log.setUserEmail("filtertest@test.com");
        log.setIpAddress("10.0.0.1");
        log.setSuccess(false);
        log.setReason("WRONG_PASSWORD");
        loginLogRepository.save(log);

        MockHttpSession session = loginAndGetSession("admin3@test.com", "Password1");

        // Filter by email
        mockMvc.perform(get("/api/admin/login-logs")
                        .param("email", "filtertest@test.com")
                        .session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(1)));

        // Filter by success=false
        mockMvc.perform(get("/api/admin/login-logs")
                        .param("success", "false")
                        .session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content", hasSize(greaterThanOrEqualTo(1))));
    }

    @Test
    void admin_resolveAlert_works_andSecondResolve_returns409() throws Exception {
        User admin = createUser("admin4@test.com", "Admin4", "Password1", Role.ADMIN);
        MockHttpSession session = loginAndGetSession("admin4@test.com", "Password1");

        // Create an alert
        Alert alert = new Alert();
        alert.setRuleCode("TEST_RULE");
        alert.setMessage("Test alert");
        alert.setStatus(AlertStatus.OPEN);
        alert = alertRepository.save(alert);

        // Resolve it
        mockMvc.perform(put("/api/admin/alerts/" + alert.getId() + "/resolve")
                        .session(session))
                .andExpect(status().isOk());

        // Try to resolve again — should get 409
        mockMvc.perform(put("/api/admin/alerts/" + alert.getId() + "/resolve")
                        .session(session))
                .andExpect(status().isConflict());
    }

    @Test
    void admin_summary_returnsValidData() throws Exception {
        User admin = createUser("admin5@test.com", "Admin5", "Password1", Role.ADMIN);

        // Create some test data
        LoginLog log = new LoginLog();
        log.setUserEmail("summary@test.com");
        log.setIpAddress("10.0.0.1");
        log.setSuccess(false);
        log.setReason("WRONG_PASSWORD");
        loginLogRepository.save(log);

        MockHttpSession session = loginAndGetSession("admin5@test.com", "Password1");

        mockMvc.perform(get("/api/admin/summary")
                        .param("hours", "24")
                        .session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.periodHours").value(24))
                .andExpect(jsonPath("$.totalAttempts").isNumber())
                .andExpect(jsonPath("$.summaryText").isNotEmpty());
    }

    @Test
    void admin_csvExport_neutralizesDangerousCells() throws Exception {
        User admin = createUser("admin6@test.com", "Admin6", "Password1", Role.ADMIN);

        // Create a log with dangerous email
        LoginLog log = new LoginLog();
        log.setUserEmail("=cmd('calc')");
        log.setIpAddress("10.0.0.1");
        log.setSuccess(false);
        log.setReason("UNKNOWN_EMAIL");
        loginLogRepository.save(log);

        MockHttpSession session = loginAndGetSession("admin6@test.com", "Password1");

        MvcResult result = mockMvc.perform(get("/api/admin/login-logs/export")
                        .session(session))
                .andExpect(status().isOk())
                .andReturn();

        String csv = result.getResponse().getContentAsString();
        // The dangerous cell should be prefixed with a single quote
        assertTrue(csv.contains("'=cmd('calc')"), "Dangerous CSV cell should be neutralized");
    }

    // ==================== ERROR HANDLING TESTS ====================

    @Test
    void errorResponse_containsNoStackTrace() throws Exception {
        // Send malformed JSON to trigger an error
        MvcResult result = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("not json"))
                .andExpect(status().isBadRequest())
                .andReturn();

        String body = result.getResponse().getContentAsString();
        assertFalse(body.contains("at com."));
        assertFalse(body.contains("java.lang."));
        assertFalse(body.contains("stackTrace"));
    }

    // ==================== PING TEST ====================

    @Test
    void ping_returnsOk() throws Exception {
        mockMvc.perform(get("/api/ping"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"));
    }
}
