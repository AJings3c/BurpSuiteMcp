package com.burpsuitemcp.settings;

import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class TokenGeneratorTest {

    @Test
    void generatesIndependent256BitTokens() {
        String first = TokenGenerator.generate();
        String second = TokenGenerator.generate();

        assertNotEquals(first, second);
        assertEquals(32, Base64.getUrlDecoder().decode(first).length);
        assertEquals(32, Base64.getUrlDecoder().decode(second).length);
    }
}
