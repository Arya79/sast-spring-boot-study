package com.example.sast.pairs;

import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 06, safe version: only local paths are accepted as redirect targets. */
@RestController
public class S06OpenRedirect {
    @GetMapping("/s06/go")
    public void go(@RequestParam String url, HttpServletResponse response) throws IOException {
        boolean localPath = url.startsWith("/") && !url.startsWith("//") && !url.contains("\\");
        response.sendRedirect(localPath ? url : "/");
    }
}
