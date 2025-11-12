package edu.nu.owaspapivulnlab.web;

import org.springframework.security.core.Authentication;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private final AppUserRepository users;

    public UserController(AppUserRepository users) {
        this.users = users;
    }

    // VULNERABILITY(API1: BOLA/IDOR) - no ownership check, any authenticated OR anonymous GET (due to SecurityConfig) can fetch any user
    @GetMapping("/{id}")
    public ResponseEntity<?> get(@PathVariable("id") Long id, Authentication auth) {
        AppUser me = users.findByUsername(auth.getName()).orElseThrow(() -> new RuntimeException("User not found"));
        AppUser target = users.findById(id).orElseThrow(() -> new RuntimeException("User not found"));

        // Only allow self or admin
        if (!target.getId().equals(me.getId()) && !"ADMIN".equalsIgnoreCase(me.getRole())) {
            return ResponseEntity.status(403).body(Map.of("error", "Access denied"));
        }

        // Don’t expose sensitive fields (Task 4 hint)
        Map<String, Object> safeUser = new HashMap<>();
        safeUser.put("id", target.getId());
        safeUser.put("username", target.getUsername());
        safeUser.put("email", target.getEmail());

        return ResponseEntity.ok(safeUser);
    }

    // VULNERABILITY(API6: Mass Assignment) - binds role/isAdmin from client
    @PostMapping
    public AppUser create(@Valid @RequestBody AppUser body) {
        return users.save(body);
    }

    // VULNERABILITY(API9: Improper Inventory + API8 Injection style): naive 'search' that can be abused for enumeration
    @GetMapping("/search")
    public List<AppUser> search(@RequestParam String q) {
        return users.search(q);
    }

    // VULNERABILITY(API3: Excessive Data Exposure) - returns all users including sensitive fields
    @GetMapping
    public List<AppUser> list() {
        return users.findAll();
    }

    // VULNERABILITY(API5: Broken Function Level Authorization) - allows regular users to delete anyone
    @DeleteMapping("/{id}")
    public ResponseEntity<?> delete(@PathVariable("id") Long id, Authentication auth) {
        AppUser me = users.findByUsername(auth.getName()).orElseThrow(() -> new RuntimeException("User not found"));
        AppUser target = users.findById(id).orElseThrow(() -> new RuntimeException("User not found"));

        // Only admins can delete other users
        if (!"ADMIN".equalsIgnoreCase(me.getRole())) {
            return ResponseEntity.status(403).body(Map.of("error", "Only admins can delete users"));
        }

        users.delete(target);
        return ResponseEntity.ok(Map.of("status", "deleted", "userId", id));
    }
}
