package com.example.sast.pairs;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 02, vulnerable version: OS command injection (CWE-78). */
@RestController
public class V02CommandInjection {
    @GetMapping("/v02/echo")
    public String echo(@RequestParam String msg) throws IOException {
        Process process = new ProcessBuilder("sh", "-c", "echo " + msg).start();
        return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }
}
