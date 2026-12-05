package com.eduguard.log;

import com.eduguard.auth.SessionHelper;
import com.eduguard.user.User;
import com.eduguard.user.UserService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * Lets a logged-in user view their own recent login history.
 * This helps users spot if someone else is trying to log into their account.
 * Any logged-in user (STUDENT, TEACHER, or ADMIN) can access this.
 */
@RestController
@RequestMapping("/api/me")
@Tag(name = "My History", description = "View your own login history")
public class MyHistoryController {

    private final LoginLogService loginLogService;
    private final UserService userService;

    public MyHistoryController(LoginLogService loginLogService, UserService userService) {
        this.loginLogService = loginLogService;
        this.userService = userService;
    }

    /**
     * Get the last 10 login attempts for the currently logged-in user.
     * Returns time, IP, success status, and reason for each attempt.
     */
    @GetMapping("/login-history")
    @Operation(summary = "Get your own last 10 login attempts (requires login)")
    public ResponseEntity<List<LoginLogDto>> myHistory(HttpSession session) {
        // A real production app would use Spring Security; this keeps the flow easy to follow.
        Long userId = SessionHelper.requireLogin(session);
        User user = userService.findById(userId);
        List<LoginLogDto> history = loginLogService.getRecentHistory(user.getEmail());
        return ResponseEntity.ok(history);
    }
}
