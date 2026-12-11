package com.example.sast.pairs;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 10, safe version: password read from the environment, compared in constant time. */
@RestController
public class S10HardcodedCredentials {
    @PostMapping("/s10/admin")
    public ResponseEntity<String> admin(@RequestParam String password) {
        String expected = System.getenv("ADMIN_PASSWORD");
        if (expected == null || expected.isEmpty()) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body("admin login disabled");
        }
        boolean match = MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8), password.getBytes(StandardCharsets.UTF_8));
        if (match) {
            return ResponseEntity.ok("ADMIN AREA");
        }
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body("denied");
    }
}
