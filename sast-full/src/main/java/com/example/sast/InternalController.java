package com.example.sast;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Internal endpoint used as the target of the server-side request forgery test (pair 04). */
@RestController
public class InternalController {
    @GetMapping("/internal/secret")
    public String secret() {
        return "INTERNAL-SECRET-42";
    }
}
