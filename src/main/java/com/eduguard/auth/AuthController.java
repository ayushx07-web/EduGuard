package com.eduguard.auth;

import com.eduguard.common.ClientIp;
import com.eduguard.user.User;
import com.eduguard.user.UserProfileDto;
import com.eduguard.user.UserService;
import com.eduguard.user.UserSummaryDto;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Handles user registration, login, logout, and "who am I" endpoints.
 * These are the public endpoints (register and login don't require a session)
 * and two protected endpoints (logout and me).
 */
@RestController
@RequestMapping("/api/auth")
@Tag(name = "Auth", description = "Register, login, logout, and profile endpoints")
public class AuthController {

    private final UserService userService;
    private final AuthService authService;

    public AuthController(UserService userService, AuthService authService) {
        this.userService = userService;
        this.authService = authService;
    }

    /**
     * Register a new user account.
     * Only STUDENT and TEACHER roles are allowed — ADMIN cannot be created here.
     */
    @PostMapping("/register")
    @Operation(summary = "Register a new user (STUDENT or TEACHER only)")
    public ResponseEntity<UserSummaryDto> register(@Valid @RequestBody RegisterRequest request) {
        User user = userService.register(
                request.getFullName(),
                request.getEmail(),
                request.getPassword(),
                request.getRole()
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(UserSummaryDto.fromUser(user));
    }

    /**
     * Log in with email and password.
     * On success, the server creates an HTTP session (stored as a cookie).
     * All subsequent requests with that cookie are "logged in".
     */
    @PostMapping("/login")
    @Operation(summary = "Log in with email and password (creates a session)")
    public ResponseEntity<UserSummaryDto> login(@Valid @RequestBody LoginRequest request,
                                                 HttpServletRequest httpRequest,
                                                 HttpSession session) {
        String ip = ClientIp.getFrom(httpRequest);
        UserSummaryDto result = authService.login(
                request.getEmail(), request.getPassword(), ip, session);
        return ResponseEntity.ok(result);
    }

    /**
     * Log out by ending the session.
     * After this, the session cookie is invalid and the user must log in again.
     */
    @PostMapping("/logout")
    @Operation(summary = "Log out (ends the session)")
    public ResponseEntity<Map<String, String>> logout(HttpSession session) {
        // requireLogin ensures only logged-in users can call logout
        SessionHelper.requireLogin(session);
        session.invalidate();
        return ResponseEntity.ok(Map.of("message", "Logged out successfully"));
    }

    /**
     * Get the currently logged-in user's profile and risk level.
     * This is a protected endpoint — requires a valid session.
     */
    @GetMapping("/me")
    @Operation(summary = "Get current user's profile and risk level (requires login)")
    public ResponseEntity<UserProfileDto> me(HttpSession session) {
        Long userId = SessionHelper.requireLogin(session);
        User user = userService.findById(userId);
        return ResponseEntity.ok(UserProfileDto.fromUser(user));
    }
}
