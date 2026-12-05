package com.eduguard.user;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

/**
 * Spring Data repository for the users table.
 * Spring automatically creates the SQL queries from method names.
 */
public interface UserRepository extends JpaRepository<User, Long> {

    /** Find a user by their email address. Used during login and registration. */
    Optional<User> findByEmail(String email);

    /** Check if an email is already taken. Used to prevent duplicate registrations. */
    boolean existsByEmail(String email);

    /** Find users filtered by role, locked status, and risk level. Used by admin. */
    @Query("SELECT u FROM User u WHERE "
            + "(:role IS NULL OR u.role = :role) AND "
            + "(:locked IS NULL OR u.locked = :locked) AND "
            + "(:riskLevel IS NULL OR u.riskLevel = :riskLevel)")
    Page<User> findFiltered(@Param("role") Role role,
                            @Param("locked") Boolean locked,
                            @Param("riskLevel") RiskLevel riskLevel,
                            Pageable pageable);

    /** Count how many accounts are currently locked. Used in admin summary. */
    long countByLockedTrue();

    /** Find all users with HIGH risk level. Used in admin summary. */
    List<User> findByRiskLevel(RiskLevel riskLevel);
}
