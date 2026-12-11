package com.example.sast.pairs;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 05, vulnerable version: reflected cross-site scripting (CWE-79). */
@RestController
public class V05CrossSiteScripting {
    @GetMapping(value = "/v05/greet", produces = MediaType.TEXT_HTML_VALUE)
    public String greet(@RequestParam String name) {
        return "<html><body><p>Hello " + name + "</p></body></html>";
    }
}
