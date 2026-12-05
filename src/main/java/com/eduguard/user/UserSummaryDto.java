package com.eduguard.user;

import lombok.Data;

/**
 * DTO returned when a user registers or logs in.
 * Contains only safe fields — passwordHash is NEVER included.
 */
@Data
public class UserSummaryDto {
    private Long id;
    private String fullName;
    private String email;
    private String role;

    public static UserSummaryDto fromUser(User user) {
        UserSummaryDto dto = new UserSummaryDto();
        dto.setId(user.getId());
        dto.setFullName(user.getFullName());
        dto.setEmail(user.getEmail());
        dto.setRole(user.getRole().name());
        return dto;
    }
}
