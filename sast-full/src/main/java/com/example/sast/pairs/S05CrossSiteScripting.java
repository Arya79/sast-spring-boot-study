package com.example.sast.pairs;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;

/** Pair 05, safe version: HTML-escaped output. */
@RestController
public class S05CrossSiteScripting {
    @GetMapping(value = "/s05/greet", produces = MediaType.TEXT_HTML_VALUE)
    public String greet(@RequestParam String name) {
        return "<html><body><p>Hello " + HtmlUtils.htmlEscape(name) + "</p></body></html>";
    }
}
