package com.example.sast.pairs;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 10, vulnerable version: hard-coded administrator password (CWE-798). */
@RestController
public class V10HardcodedCredentials {
    private static final String ADMIN_PASSWORD = "Adm1n-Pass-2026!";

    @PostMapping("/v10/admin")
    public ResponseEntity<String> admin(@RequestParam String password) {
        if (ADMIN_PASSWORD.equals(password)) {
            return ResponseEntity.ok("ADMIN AREA");
        }
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body("denied");
    }
}
