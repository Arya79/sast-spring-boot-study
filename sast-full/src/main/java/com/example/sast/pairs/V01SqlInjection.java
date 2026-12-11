package com.example.sast.pairs;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 01, vulnerable version: SQL injection (CWE-89). */
@RestController
public class V01SqlInjection {
    private final JdbcTemplate jdbc;

    public V01SqlInjection(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/v01/users")
    public List<Map<String, Object>> find(@RequestParam String name) {
        String sql = "SELECT id, name FROM users WHERE name = '" + name + "'";
        return jdbc.queryForList(sql);
    }
}
