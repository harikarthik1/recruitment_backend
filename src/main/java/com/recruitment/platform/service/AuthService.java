package com.recruitment.platform.service;

import com.recruitment.platform.dto.AuthResponse;
import com.recruitment.platform.dto.LoginRequest;
import com.recruitment.platform.dto.UserProfileResponse;
import com.recruitment.platform.security.JwtService;
import com.recruitment.platform.security.UserPrincipal;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

/**
 * Handles authentication and JWT issuance.
 */
@Service
@RequiredArgsConstructor
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final UserService userService;

    public AuthResponse login(LoginRequest request) {
        String normalizedEmail = request.email().trim().toLowerCase();
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(normalizedEmail, request.password())
        );

        UserPrincipal principal = (UserPrincipal) authentication.getPrincipal();
        String token = jwtService.generateToken(principal);
        UserProfileResponse profile = userService.getProfile(principal);

        return new AuthResponse(token, "Bearer", jwtService.getExpirationMs(), profile);
    }
}
