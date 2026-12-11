package com.example.sast.pairs;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 02, safe version: allow-list validation and no shell. */
@RestController
public class S02CommandInjection {
    private static final Pattern SAFE_TEXT = Pattern.compile("[A-Za-z0-9 ]{1,40}");

    @GetMapping("/s02/echo")
    public ResponseEntity<String> echo(@RequestParam String msg) throws IOException {
        if (!SAFE_TEXT.matcher(msg).matches()) {
            return ResponseEntity.badRequest().body("invalid input");
        }
        Process process = new ProcessBuilder("/bin/echo", msg).start();
        return ResponseEntity.ok(new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
    }
}
