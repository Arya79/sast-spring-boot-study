package com.example.sast.pairs;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

/** Pair 04, vulnerable version: server-side request forgery (CWE-918). */
@RestController
public class V04ServerSideRequestForgery {
    private final RestTemplate rest = new RestTemplate();

    @GetMapping("/v04/fetch")
    public String fetch(@RequestParam String url) {
        return rest.getForObject(url, String.class);
    }
}
