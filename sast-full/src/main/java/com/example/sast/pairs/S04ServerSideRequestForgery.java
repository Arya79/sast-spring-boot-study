package com.example.sast.pairs;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Set;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

/** Pair 04, safe version: only HTTPS requests to allow-listed hosts. */
@RestController
public class S04ServerSideRequestForgery {
    private static final Set<String> ALLOWED_HOSTS = Set.of("example.com", "www.example.com");
    private final RestTemplate rest = new RestTemplate();

    @GetMapping("/s04/fetch")
    public ResponseEntity<String> fetch(@RequestParam String url) {
        URI uri;
        try {
            uri = new URI(url);
        } catch (URISyntaxException e) {
            return ResponseEntity.badRequest().body("invalid URL");
        }
        if (!"https".equals(uri.getScheme()) || !ALLOWED_HOSTS.contains(uri.getHost())) {
            return ResponseEntity.badRequest().body("host not allowed");
        }
        return ResponseEntity.ok(rest.getForObject(uri, String.class));
    }
}
