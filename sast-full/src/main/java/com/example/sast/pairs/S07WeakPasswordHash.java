package com.example.sast.pairs;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.HexFormat;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 07, safe version: salted PBKDF2 with 210 000 iterations. */
@RestController
public class S07WeakPasswordHash {
    private static final SecureRandom RANDOM = new SecureRandom();

    @PostMapping("/s07/hash")
    public String hash(@RequestParam String password) throws GeneralSecurityException {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 210_000, 256);
        byte[] key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        spec.clearPassword();
        return HexFormat.of().formatHex(salt) + ":" + HexFormat.of().formatHex(key);
    }
}
