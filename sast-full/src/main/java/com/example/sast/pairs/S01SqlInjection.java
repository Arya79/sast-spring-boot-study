package com.example.sast.pairs;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 01, safe version: parameterised query. */
@RestController
public class S01SqlInjection {
    private final JdbcTemplate jdbc;

    public S01SqlInjection(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/s01/users")
    public List<Map<String, Object>> find(@RequestParam String name) {
        return jdbc.queryForList("SELECT id, name FROM users WHERE name = ?", name);
    }
}
