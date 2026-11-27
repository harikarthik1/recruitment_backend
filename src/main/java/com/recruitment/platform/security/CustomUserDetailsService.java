package com.recruitment.platform.security;

import com.recruitment.platform.repository.AdminRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/**
 * Loads user principals by email across the platform's independent user repositories.
 */
@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {

    private final AdminRepository adminRepository;

    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        String normalizedEmail = email.trim().toLowerCase();
        return adminRepository.findByEmail(normalizedEmail)
                .map(UserPrincipal::fromAdmin)
                .orElseThrow(() -> new UsernameNotFoundException("User not found with email: " + email));
    }
}
