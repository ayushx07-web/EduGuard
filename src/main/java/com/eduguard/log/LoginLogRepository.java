package com.eduguard.log;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Spring Data repository for the login_log table.
 * Provides methods to query login attempts for security analysis.
 */
public interface LoginLogRepository extends JpaRepository<LoginLog, Long> {

    /** Find login logs for a user, newest first. Used for "my history". */
    List<LoginLog> findTop10ByUserEmailOrderByAttemptTimeDesc(String userEmail);

    /**
     * Count failed attempts for one email within a time window.
     * Used by Rule A (brute force detection).
     */
    @Query("SELECT COUNT(l) FROM LoginLog l WHERE l.userEmail = :email "
            + "AND l.success = false AND l.attemptTime >= :since")
    long countRecentFailedByEmail(@Param("email") String email,
                                  @Param("since") LocalDateTime since);

    /**
     * Count how many distinct emails have failed from the same IP within a time window.
     * Used by Rule B (suspicious IP detection).
     */
    @Query("SELECT COUNT(DISTINCT l.userEmail) FROM LoginLog l WHERE l.ipAddress = :ip "
            + "AND l.success = false AND l.attemptTime >= :since")
    long countDistinctFailedEmailsByIp(@Param("ip") String ip,
                                       @Param("since") LocalDateTime since);

    /**
     * Check if a user has ever successfully logged in from a given IP.
     * Used by Rule C (new IP detection).
     */
    boolean existsByUserEmailAndIpAddressAndSuccessTrue(String userEmail, String ipAddress);

    /**
     * Check if a user has ANY successful login ever.
     * Used by Rule C to skip the alert on the very first login.
     */
    boolean existsByUserEmailAndSuccessTrue(String userEmail);

    /**
     * Count failed attempts for one email in the last 24 hours.
     * Used by RiskService to calculate the risk level.
     */
    @Query("SELECT COUNT(l) FROM LoginLog l WHERE l.userEmail = :email "
            + "AND l.success = false AND l.attemptTime >= :since")
    long countFailedSince(@Param("email") String email, @Param("since") LocalDateTime since);

    /**
     * Find login logs with optional filters, newest first.
     * Used by the admin endpoint. All parameters are optional.
     */
    @Query("SELECT l FROM LoginLog l WHERE "
            + "(:email IS NULL OR l.userEmail = :email) AND "
            + "(:success IS NULL OR l.success = :success) AND "
            + "(:from IS NULL OR l.attemptTime >= :from) AND "
            + "(:to IS NULL OR l.attemptTime <= :to) "
            + "ORDER BY l.attemptTime DESC")
    Page<LoginLog> findFiltered(@Param("email") String email,
                                @Param("success") Boolean success,
                                @Param("from") LocalDateTime from,
                                @Param("to") LocalDateTime to,
                                Pageable pageable);

    /**
     * Find latest login logs with optional filters, for CSV export (up to 500).
     */
    @Query("SELECT l FROM LoginLog l WHERE "
            + "(:email IS NULL OR l.userEmail = :email) AND "
            + "(:success IS NULL OR l.success = :success) AND "
            + "(:from IS NULL OR l.attemptTime >= :from) AND "
            + "(:to IS NULL OR l.attemptTime <= :to) "
            + "ORDER BY l.attemptTime DESC")
    List<LoginLog> findFilteredList(@Param("email") String email,
                                    @Param("success") Boolean success,
                                    @Param("from") LocalDateTime from,
                                    @Param("to") LocalDateTime to,
                                    Pageable pageable);

    /** Count all attempts within a time window. Used for the admin summary. */
    @Query("SELECT COUNT(l) FROM LoginLog l WHERE l.attemptTime >= :since")
    long countSince(@Param("since") LocalDateTime since);

    /** Count failed attempts within a time window. Used for the admin summary. */
    @Query("SELECT COUNT(l) FROM LoginLog l WHERE l.success = false AND l.attemptTime >= :since")
    long countFailedSinceAll(@Param("since") LocalDateTime since);

    /** Count successful attempts within a time window. Used for the admin summary. */
    @Query("SELECT COUNT(l) FROM LoginLog l WHERE l.success = true AND l.attemptTime >= :since")
    long countSuccessSince(@Param("since") LocalDateTime since);

    /**
     * Find the top failing IPs within a time window.
     * Returns arrays of [ipAddress, count].
     */
    @Query("SELECT l.ipAddress, COUNT(l) as cnt FROM LoginLog l "
            + "WHERE l.success = false AND l.attemptTime >= :since "
            + "GROUP BY l.ipAddress ORDER BY cnt DESC")
    List<Object[]> findTopFailingIps(@Param("since") LocalDateTime since, Pageable pageable);
}
