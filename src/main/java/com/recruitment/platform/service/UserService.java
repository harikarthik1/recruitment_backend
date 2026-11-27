package com.recruitment.platform.service;

import com.recruitment.platform.dto.ChangePasswordRequest;
import com.recruitment.platform.dto.UpdateProfileRequest;
import com.recruitment.platform.dto.UserProfileResponse;
import com.recruitment.platform.entity.Admin;
import com.recruitment.platform.entity.Role;
import com.recruitment.platform.exception.InvalidPasswordException;
import com.recruitment.platform.exception.ResourceNotFoundException;
import com.recruitment.platform.repository.AdminRepository;
import com.recruitment.platform.security.UserPrincipal;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages profile retrieval and updates for authenticated users.
 */
@Service
@RequiredArgsConstructor
public class UserService {

    private final AdminRepository adminRepository;
    private final PasswordEncoder passwordEncoder;

    @Transactional(readOnly = true)
    public UserProfileResponse getProfile(UserPrincipal principal) {
        if (principal.getRole() == Role.ADMIN) {
            Admin admin = findAdmin(principal);
            return toProfileResponse(admin);
        }
        throw new ResourceNotFoundException("User profile not found for role: " + principal.getRole());
    }

    @Transactional
    public UserProfileResponse updateProfile(UserPrincipal principal, UpdateProfileRequest request) {
        if (principal.getRole() == Role.ADMIN) {
            Admin admin = findAdmin(principal);
            admin.setFullName(request.fullName().trim());
            Admin saved = adminRepository.save(admin);
            return toProfileResponse(saved);
        }
        throw new ResourceNotFoundException("User profile not found for role: " + principal.getRole());
    }

    @Transactional
    public void changePassword(UserPrincipal principal, ChangePasswordRequest request) {
        if (principal.getRole() == Role.ADMIN) {
            Admin admin = findAdmin(principal);
            if (!passwordEncoder.matches(request.currentPassword(), admin.getPassword())) {
                throw new InvalidPasswordException("Current password is incorrect");
            }
            if (passwordEncoder.matches(request.newPassword(), admin.getPassword())) {
                throw new InvalidPasswordException("New password must be different from current password");
            }
            admin.setPassword(passwordEncoder.encode(request.newPassword()));
            adminRepository.save(admin);
            return;
        }
        throw new ResourceNotFoundException("User profile not found for role: " + principal.getRole());
    }

    private Admin findAdmin(UserPrincipal principal) {
        return adminRepository.findById(principal.getId())
                .orElseThrow(() -> new ResourceNotFoundException("Admin not found"));
    }

    private UserProfileResponse toProfileResponse(Admin admin) {
        return new UserProfileResponse(
                admin.getId(),
                admin.getFullName(),
                admin.getEmail(),
                admin.getRole(),
                admin.getCreatedAt(),
                admin.getUpdatedAt()
        );
    }
}
