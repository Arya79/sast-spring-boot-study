package com.example.sast.pairs;

import java.util.Random;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Pair 09, vulnerable version: predictable token from java.util.Random (CWE-330). */
@RestController
public class V09InsecureRandom {
    private static final Random RANDOM = new Random();

    @GetMapping("/v09/token")
    public String token() {
        return Integer.toString(RANDOM.nextInt());
    }
}
