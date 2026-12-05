package com.eduguard.alert;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.Optional;

/**
 * Spring Data repository for the alerts table.
 * Provides methods to find, filter, and check for duplicate alerts.
 */
public interface AlertRepository extends JpaRepository<Alert, Long> {

    /**
     * Count similar OPEN alerts created recently.
     * Returns the count so the caller can check > 0.
     * We match on ruleCode + (email or IP) + created within the last 10 minutes.
     * Note: JPQL COUNT returns Long, not boolean — we return long and check > 0 in the caller.
     */
    @Query("SELECT COUNT(a) FROM Alert a WHERE a.ruleCode = :ruleCode "
            + "AND a.status = com.eduguard.alert.AlertStatus.OPEN "
            + "AND a.createdAt >= :since "
            + "AND ((:email IS NOT NULL AND a.userEmail = :email) "
            + "     OR (:ip IS NOT NULL AND a.ipAddress = :ip))")
    long countRecentDuplicate(@Param("ruleCode") String ruleCode,
                               @Param("email") String email,
                               @Param("ip") String ip,
                               @Param("since") LocalDateTime since);

    /** Find alerts with an optional status filter, newest first. */
    @Query("SELECT a FROM Alert a WHERE (:status IS NULL OR a.status = :status) "
            + "ORDER BY a.createdAt DESC")
    Page<Alert> findFiltered(@Param("status") AlertStatus status, Pageable pageable);

    /** Count OPEN alerts. Used in admin summary. */
    long countByStatus(AlertStatus status);

    /** Count alerts by ruleCode and status since a given time. Used in admin summary. */
    @Query("SELECT COUNT(a) FROM Alert a WHERE a.ruleCode = :ruleCode "
            + "AND a.status = :status AND a.createdAt >= :since")
    long countByRuleCodeAndStatusSince(@Param("ruleCode") String ruleCode,
                                       @Param("status") AlertStatus status,
                                       @Param("since") LocalDateTime since);
}
