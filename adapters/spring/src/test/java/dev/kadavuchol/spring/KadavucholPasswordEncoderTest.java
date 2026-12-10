package dev.kadavuchol.spring;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;

class KadavucholPasswordEncoderTest {

    private final PasswordEncoder encoder = new KadavucholPasswordEncoder();

    @Test
    void encodesPrefixedArgon2idAndVerifiesThePassword() {
        String encoded = encoder.encode("correct horse battery staple");
        assertTrue(encoded.startsWith("{argon2}$argon2id$"));
        assertTrue(encoder.matches("correct horse battery staple", encoded));
        assertFalse(encoder.matches("wrong", encoded));
    }

    @Test
    void verifiesAnExistingPrefixedBcryptHash() {
        String bcrypt = new BCryptPasswordEncoder(10).encode("legacy passphrase");
        String prefixed = "{bcrypt}" + bcrypt;
        assertTrue(encoder.matches("legacy passphrase", prefixed));
        assertFalse(encoder.matches("wrong", prefixed));
        assertTrue(encoder.upgradeEncoding(prefixed));
    }

    @Test
    void verifiesAndUpgradesAPrefixedPbkdf2Hash() {
        String pbkdf2 = "{pbkdf2}" + Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8().encode("legacy passphrase");
        assertTrue(encoder.matches("legacy passphrase", pbkdf2));
        assertFalse(encoder.matches("wrong", pbkdf2));
        assertTrue(encoder.upgradeEncoding(pbkdf2));
    }

    @Test
    void verifiesAnUnprefixedLegacyBcryptHash() {
        String bcrypt = new BCryptPasswordEncoder(10).encode("legacy passphrase");
        assertTrue(encoder.matches("legacy passphrase", bcrypt));
        assertTrue(encoder.upgradeEncoding(bcrypt));
    }

    @Test
    void malformedValuesAreRejectedWithoutThrowing() {
        assertFalse(encoder.matches("anything", ""));
        assertFalse(encoder.matches("anything", "not-a-hash"));
        assertTrue(encoder.upgradeEncoding("not-a-hash"));
    }

    @Test
    void encodingIsSalted() {
        assertNotEquals(encoder.encode("same password"), encoder.encode("same password"));
    }
}
