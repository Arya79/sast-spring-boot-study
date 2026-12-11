package com.example.sast.pairs;

import java.security.SecureRandom;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Pair 09, safe version: token from SecureRandom. */
@RestController
public class S09InsecureRandom {
    private static final SecureRandom RANDOM = new SecureRandom();

    @GetMapping("/s09/token")
    public String token() {
        return Integer.toString(RANDOM.nextInt());
    }
}
