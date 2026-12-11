package com.example.sast.pairs;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Pair 08, vulnerable version: broken cipher DES in ECB mode (CWE-327). */
@RestController
public class V08WeakCipher {
    private static final byte[] KEY = "k3yB1tes".getBytes(StandardCharsets.UTF_8);

    @GetMapping("/v08/encrypt")
    public String encrypt(@RequestParam String text) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "DES"));
        return Base64.getEncoder().encodeToString(cipher.doFinal(text.getBytes(StandardCharsets.UTF_8)));
    }
}
