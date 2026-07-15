package com.burpsuitemcp.evidence;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

public final class PrincipalIds {

    private PrincipalIds() {
    }

    public static String fromBearerToken(String bearerToken) {
        Objects.requireNonNull(bearerToken);
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(bearerToken.getBytes(StandardCharsets.UTF_8));
            return "token:" + HexFormat.of().formatHex(digest, 0, 16);
        }
        catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
