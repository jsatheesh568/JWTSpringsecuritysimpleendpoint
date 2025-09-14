package com.springsecurity.studentDemo.jwt;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;

@Component
public class JwtUtil {

    private final SecretKey secretKey;
    private final long accessTokenExpMs;

    public JwtUtil(@Value("${jwt.secret}") String secret,
                   @Value("${jwt.access-token-exp-ms}") long accessTokenExpMs) {
        if (secret == null || secret.length() < 32) {
            throw new IllegalArgumentException("JWT secret must be at least 32 characters");
        }
        this.secretKey = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.accessTokenExpMs = accessTokenExpMs;
    }

    /** Create a signed JWT (HS256) with username + roles. */
    public String generateAccessToken(String username, List<String> roles) {
        Instant now = Instant.now();
        Instant expiry = now.plusMillis(accessTokenExpMs);

        return Jwts.builder()
                .setSubject(username)                   // sub
                .claim("roles", roles)                  // custom claim
                .setIssuedAt(Date.from(now))            // iat
                .setExpiration(Date.from(expiry))       // exp
                .setId(UUID.randomUUID().toString())    // jti (useful for revocation)
                .signWith(secretKey, SignatureAlgorithm.HS256) // sign token
                .compact();
    }

    /** Validate token: verifies signature and expiry; returns parsed claims. */
    public Jws<Claims> validateAndGetClaims(String token) throws JwtException {
        return Jwts.parserBuilder()
                .setSigningKey(secretKey)
                .build()
                .parseClaimsJws(token); // throws JwtException if invalid/expired
    }

    /** Convenience: extract username */
    public String extractUsername(String token) {
        return validateAndGetClaims(token).getBody().getSubject();
    }
}