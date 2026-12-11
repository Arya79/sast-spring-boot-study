package com.example.sast.pairs;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 03, vulnerable version: path traversal (CWE-22). */
@RestController
public class V03PathTraversal {
    @GetMapping("/v03/file")
    public String read(@RequestParam String name) throws IOException {
        return Files.readString(Paths.get("data/" + name));
    }
}
