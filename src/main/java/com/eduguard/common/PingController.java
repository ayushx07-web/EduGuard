package com.eduguard.common;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * A simple health-check endpoint. Returns "ok" if the server is running.
 * This is public — no login required.
 */
@RestController
@RequestMapping("/api")
@Tag(name = "Health", description = "Health check endpoint")
public class PingController {

    @GetMapping("/ping")
    @Operation(summary = "Health check — returns ok if the server is running")
    public ResponseEntity<Map<String, String>> ping() {
        return ResponseEntity.ok(Map.of("status", "ok"));
    }
}
