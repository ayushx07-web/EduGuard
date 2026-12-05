package com.eduguard.log;

import org.springframework.stereotype.Service;

import java.util.List;

/**
 * Service for login log queries.
 * Provides methods to get a user's own login history.
 */
@Service
public class LoginLogService {

    private final LoginLogRepository loginLogRepository;

    public LoginLogService(LoginLogRepository loginLogRepository) {
        this.loginLogRepository = loginLogRepository;
    }

    /**
     * Get the last 10 login attempts for a specific user email.
     * This lets users see if someone else is trying to access their account.
     */
    public List<LoginLogDto> getRecentHistory(String email) {
        return loginLogRepository.findTop10ByUserEmailOrderByAttemptTimeDesc(email)
                .stream()
                .map(LoginLogDto::fromLog)
                .toList();
    }
}
