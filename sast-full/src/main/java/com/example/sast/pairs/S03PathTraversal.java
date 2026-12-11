package com.example.sast.pairs;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 03, safe version: normalised path must stay inside the base folder. */
@RestController
public class S03PathTraversal {
    private static final Path BASE = Paths.get("data").toAbsolutePath().normalize();

    @GetMapping("/s03/file")
    public ResponseEntity<String> read(@RequestParam String name) throws IOException {
        Path target = BASE.resolve(name).normalize();
        if (!target.startsWith(BASE)) {
            return ResponseEntity.badRequest().body("invalid path");
        }
        return ResponseEntity.ok(Files.readString(target));
    }
}
