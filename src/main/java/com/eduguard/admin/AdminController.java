package com.eduguard.admin;

import com.eduguard.alert.AlertDto;
import com.eduguard.auth.SessionHelper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpSession;
import org.springframework.data.domain.Page;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.Map;

/**
 * Admin-only endpoints for managing users, viewing logs and alerts,
 * unlocking accounts, and getting a security summary.
 * Every method calls SessionHelper.requireAdmin() first to ensure
 * only logged-in admins can access these features.
 *
 * A real production app would use Spring Security; this keeps the flow easy to follow.
 */
@RestController
@RequestMapping("/api/admin")
@Tag(name = "Admin", description = "Admin-only endpoints for security management")
public class AdminController {

    private final AdminService adminService;

    public AdminController(AdminService adminService) {
        this.adminService = adminService;
    }

    /**
     * List all users with optional filters: role, locked, riskLevel.
     * Supports pagination with page (default 0) and size (default 10, max 50).
     */
    @GetMapping("/users")
    @Operation(summary = "List users with optional filters (admin only)")
    public ResponseEntity<Page<AdminUserDto>> listUsers(
            @RequestParam(required = false) String role,
            @RequestParam(required = false) Boolean locked,
            @RequestParam(required = false) String riskLevel,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size,
            HttpSession session) {
        SessionHelper.requireAdmin(session);
        return ResponseEntity.ok(adminService.listUsers(role, locked, riskLevel, page, size));
    }

    /** Unlock a user account: sets locked=false and failedAttempts=0. */
    @PostMapping("/users/{id}/unlock")
    @Operation(summary = "Unlock a user account (admin only)")
    public ResponseEntity<Map<String, String>> unlockUser(@PathVariable Long id,
                                                           HttpSession session) {
        SessionHelper.requireAdmin(session);
        adminService.unlockUser(id);
        return ResponseEntity.ok(Map.of("message", "User unlocked successfully"));
    }

    /**
     * List login logs with optional filters: email, success, from, to.
     * Newest first. Supports pagination.
     */
    @GetMapping("/login-logs")
    @Operation(summary = "List login logs with optional filters (admin only)")
    public ResponseEntity<Page<AdminLogDto>> listLogs(
            @RequestParam(required = false) String email,
            @RequestParam(required = false) Boolean success,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime to,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size,
            HttpSession session) {
        SessionHelper.requireAdmin(session);
        return ResponseEntity.ok(adminService.listLogs(email, success, from, to, page, size));
    }

    /** List alerts with optional status filter (OPEN or RESOLVED). Newest first. */
    @GetMapping("/alerts")
    @Operation(summary = "List alerts with optional status filter (admin only)")
    public ResponseEntity<Page<AlertDto>> listAlerts(
            @RequestParam(required = false) String status,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size,
            HttpSession session) {
        SessionHelper.requireAdmin(session);
        return ResponseEntity.ok(adminService.listAlerts(status, page, size));
    }

    /** Resolve an alert. Already resolved -> 409 Conflict. */
    @PutMapping("/alerts/{id}/resolve")
    @Operation(summary = "Resolve an alert (admin only)")
    public ResponseEntity<Map<String, String>> resolveAlert(@PathVariable Long id,
                                                              HttpSession session) {
        SessionHelper.requireAdmin(session);
        adminService.resolveAlert(id);
        return ResponseEntity.ok(Map.of("message", "Alert resolved successfully"));
    }

    /**
     * Get a security summary report.
     * Hours parameter controls the time window (default 24, allowed 1-168).
     */
    @GetMapping("/summary")
    @Operation(summary = "Get a security summary report (admin only)")
    public ResponseEntity<SummaryDto> getSummary(
            @RequestParam(defaultValue = "24") int hours,
            HttpSession session) {
        SessionHelper.requireAdmin(session);
        return ResponseEntity.ok(adminService.generateSummary(hours));
    }

    /**
     * Export login logs as CSV. Returns a downloadable CSV file.
     * Protects against CSV injection by prefixing dangerous cell values.
     */
    @GetMapping("/login-logs/export")
    @Operation(summary = "Export login logs as CSV (admin only)")
    public ResponseEntity<String> exportLogsCsv(
            @RequestParam(required = false) String email,
            @RequestParam(required = false) Boolean success,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime to,
            HttpSession session) {
        SessionHelper.requireAdmin(session);
        String csv = adminService.exportLogsCsv(email, success, from, to);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=login_logs.csv")
                .contentType(MediaType.parseMediaType("text/csv"))
                .body(csv);
    }
}
