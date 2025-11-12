package edu.nu.owaspapivulnlab.config;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;


@Configuration
public class SecurityConfig {

    //Secret key for JWT validation 
    //app.jwt.secret=Muhammd-Ali-Jauhar-22I-1705_SecretKey
    @Value("${app.jwt.secret}")
    private String secret;

    //Password Security: BCrypt Password Encoder 
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }


    //removed VULNERABILITY(API7 Security Misconfiguration): overly permissive CORS/CSRF and antMatchers order
    // VULNERABILITY: broad permitAll on GET allows data scraping (API1/2 depending on context)
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {

        http
            // disable CSRF for stateless APIs
            .csrf(csrf -> csrf.disable())
            .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

            .authorizeHttpRequests(reg -> reg
                // Public endpoints
                .requestMatchers("/api/auth/**", "/h2-console/**").permitAll()

                // Only ADMIN can access /api/admin/**
                .requestMatchers("/api/admin/**").hasRole("ADMIN")

                // Authenticated user endpoints
                .requestMatchers("/api/users/**", "/api/accounts/**").authenticated()
                
                // Everything else requires authentication
                .anyRequest().authenticated()
            );

        // allow H2 console to work in dev
        http.headers(h -> h.frameOptions(f -> f.disable()));

        // Add our improved JWT filter before username/password filter
        http.addFilterBefore(new JwtAuthFilter(secret), org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    // Minimal JWT filter (VULNERABILITY: weak validation - no audience, issuer checks; long TTL)
    static class JwtAuthFilter extends OncePerRequestFilter {
        private final String secret;

        JwtAuthFilter(String secret) {
            this.secret = secret;
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request,
                                        HttpServletResponse response,
                                        FilterChain filterChain)
                throws ServletException, IOException {

            String auth = request.getHeader("Authorization");

            if (auth != null && auth.startsWith("Bearer ")) {
                String token = auth.substring(7);

                try {
                    // ✅ Parse & validate JWT
                    Claims claims = Jwts.parserBuilder()
                            .requireIssuer("owasp-api-vuln-lab")   // expected issuer
                            .requireAudience("owasp-clients")       // expected audience
                            .setSigningKey(Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8)))
                            .build()
                            .parseClaimsJws(token)
                            .getBody();

                    String username = claims.getSubject();
                    String role = (String) claims.get("role");

                    // Build authentication object
                    java.util.List<SimpleGrantedAuthority> authority =
                        role != null
                            ? Collections.singletonList(new SimpleGrantedAuthority("ROLE_" + role))
                            : Collections.emptyList();

                    UsernamePasswordAuthenticationToken authentication =
                        new UsernamePasswordAuthenticationToken(username, null, authority);

                    SecurityContextHolder.getContext().setAuthentication(authentication);

                } catch (JwtException e) {
                    // removed VULNERABILITY: swallow errors; continue as anonymous (API7)
                    // Invalid or expired JWT → immediately reject
                    response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Invalid or expired JWT");
                    return;
                }
            }

            // continue request chain
            filterChain.doFilter(request, response);
        }
    }
}

