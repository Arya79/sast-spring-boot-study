package com.example.sast.pairs;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/** Pair 11, vulnerable version: deserialisation of untrusted data (CWE-502). */
@RestController
public class V11InsecureDeserialization {
    @PostMapping(value = "/v11/import", consumes = MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public String importObject(@RequestBody byte[] body) throws IOException, ClassNotFoundException {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(body))) {
            Object imported = in.readObject();
            return "Imported object of type " + imported.getClass().getName();
        }
    }
}
