package com.springsecurity.studentDemo.auth;

import com.springsecurity.studentDemo.jwt.JwtUtil;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthenticationManager authManager;
    private final JwtUtil jwtUtil;
    private final UserDetailsService uds;

    public AuthController(AuthenticationManager authManager, JwtUtil jwtUtil, UserDetailsService uds) {
        this.authManager = authManager;
        this.jwtUtil = jwtUtil;
        this.uds = uds;
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody AuthRequest req) {
        try {
            // 1) Authenticate credentials (throws on failure)
            authManager.authenticate(new UsernamePasswordAuthenticationToken(req.username(), req.password()));
        } catch (AuthenticationException ex) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Invalid credentials"));
        }

        // 2) Load user to extract roles
        UserDetails ud = uds.loadUserByUsername(req.username());
        List<String> roles = ud.getAuthorities().stream().map(a -> a.getAuthority()).toList();

        // 3) Generate JWT
        String token = jwtUtil.generateAccessToken(req.username(), roles);

        // 4) Return token in JSON
        return ResponseEntity.ok(Map.of("accessToken", token));
    }
}
