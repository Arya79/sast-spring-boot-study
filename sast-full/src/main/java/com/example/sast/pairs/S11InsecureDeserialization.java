package com.example.sast.pairs;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/** Pair 11, safe version: JSON mapped to one fixed data type. */
@RestController
public class S11InsecureDeserialization {
    public record Note(String text) {
    }

    @PostMapping(value = "/s11/import", consumes = MediaType.APPLICATION_JSON_VALUE)
    public String importNote(@RequestBody Note note) {
        return "Imported note with " + note.text().length() + " characters";
    }
}
