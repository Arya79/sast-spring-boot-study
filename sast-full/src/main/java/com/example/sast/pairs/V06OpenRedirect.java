package com.example.sast.pairs;

import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 06, vulnerable version: open redirect (CWE-601). */
@RestController
public class V06OpenRedirect {
    @GetMapping("/v06/go")
    public void go(@RequestParam String url, HttpServletResponse response) throws IOException {
        response.sendRedirect(url);
    }
}
