package com.eduguard;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Main entry point for the EduGuard application.
 * This starts the embedded Tomcat server and loads all Spring beans.
 */
@SpringBootApplication
public class EduGuardApplication {

    public static void main(String[] args) {
        SpringApplication.run(EduGuardApplication.class, args);
    }
}
