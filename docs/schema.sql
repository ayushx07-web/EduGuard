-- EduGuard Database Schema
-- MySQL 8 syntax
-- Use this file to create the tables manually in production.
-- In dev, Hibernate creates them automatically (ddl-auto: update).

CREATE DATABASE IF NOT EXISTS eduguard_db
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE eduguard_db;

-- ============================================================
-- Table: users
-- Stores all registered users (students, teachers, admins).
-- ============================================================
CREATE TABLE IF NOT EXISTS users (
    id              BIGINT          NOT NULL AUTO_INCREMENT,
    email           VARCHAR(255)    NOT NULL,
    full_name       VARCHAR(255)    NOT NULL,
    password_hash   VARCHAR(255)    NOT NULL,
    role            VARCHAR(50)     NOT NULL COMMENT 'STUDENT, TEACHER, or ADMIN',
    failed_attempts INT             NOT NULL DEFAULT 0,
    locked          BOOLEAN         NOT NULL DEFAULT FALSE,
    locked_until    DATETIME        NULL,
    risk_level      VARCHAR(50)     NOT NULL DEFAULT 'LOW' COMMENT 'LOW, MEDIUM, or HIGH',
    last_login_at   DATETIME        NULL,
    last_login_ip   VARCHAR(100)    NULL,
    created_at      DATETIME        NOT NULL,

    PRIMARY KEY (id),
    UNIQUE KEY uq_users_email (email),
    INDEX idx_users_risk_level (risk_level),
    INDEX idx_users_locked (locked)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ============================================================
-- Table: login_log
-- Append-only audit log of every login attempt.
-- NEVER UPDATE OR DELETE rows in this table.
-- ============================================================
CREATE TABLE IF NOT EXISTS login_log (
    id           BIGINT       NOT NULL AUTO_INCREMENT,
    user_email   VARCHAR(255) NOT NULL,
    ip_address   VARCHAR(100) NOT NULL,
    success      BOOLEAN      NOT NULL,
    reason       VARCHAR(50)  NOT NULL COMMENT 'OK, WRONG_PASSWORD, UNKNOWN_EMAIL, ACCOUNT_LOCKED',
    attempt_time DATETIME     NOT NULL,

    PRIMARY KEY (id),
    INDEX idx_login_log_email_time (user_email, attempt_time),
    INDEX idx_login_log_ip_time    (ip_address, attempt_time),
    INDEX idx_login_log_success    (success)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ============================================================
-- Table: alerts
-- Security alerts raised by the detection rules.
-- ============================================================
CREATE TABLE IF NOT EXISTS alerts (
    id          BIGINT       NOT NULL AUTO_INCREMENT,
    user_email  VARCHAR(255) NULL,
    ip_address  VARCHAR(100) NULL,
    rule_code   VARCHAR(50)  NOT NULL COMMENT 'BRUTE_FORCE, SUSPICIOUS_IP, NEW_IP_LOGIN',
    message     TEXT         NOT NULL,
    status      VARCHAR(50)  NOT NULL DEFAULT 'OPEN' COMMENT 'OPEN or RESOLVED',
    created_at  DATETIME     NOT NULL,

    PRIMARY KEY (id),
    INDEX idx_alerts_status      (status),
    INDEX idx_alerts_user_email  (user_email),
    INDEX idx_alerts_rule_code   (rule_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
