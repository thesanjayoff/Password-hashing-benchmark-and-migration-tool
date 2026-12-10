package dev.kadavuchol.spring;

import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;

/**
 * Spring Security {@link PasswordEncoder} that writes prefixed Argon2id values
 * and still verifies existing bcrypt and Argon2 values.
 *
 * <p>Spring Security's own password upgrade hook can then replace the stored
 * value after a successful login. This class never implements a hash primitive.
 */
public final class KadavucholPasswordEncoder implements PasswordEncoder {

    public static final int SALT_LENGTH = 16;
    public static final int HASH_LENGTH = 32;
    public static final int PARALLELISM = 4;
    public static final int MEMORY_KIB = 65536;
    public static final int ITERATIONS = 3;

    private final DelegatingPasswordEncoder delegating;

    public KadavucholPasswordEncoder() {
        this(new Argon2PasswordEncoder(SALT_LENGTH, HASH_LENGTH, PARALLELISM, MEMORY_KIB, ITERATIONS));
    }

    KadavucholPasswordEncoder(Argon2PasswordEncoder argon2) {
        Map<String, PasswordEncoder> encoders = new LinkedHashMap<>();
        encoders.put("argon2", argon2);
        encoders.put("bcrypt", new BCryptPasswordEncoder(12));
        encoders.put("pbkdf2", Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8());
        DelegatingPasswordEncoder delegate = new DelegatingPasswordEncoder("argon2", encoders);
        delegate.setDefaultPasswordEncoderForMatches(new LegacyPasswordEncoder(argon2));
        this.delegating = delegate;
    }

    @Override
    public String encode(CharSequence rawPassword) {
        return delegating.encode(rawPassword);
    }

    @Override
    public boolean matches(CharSequence rawPassword, String encodedPassword) {
        if (encodedPassword == null || encodedPassword.isEmpty()) {
            return false;
        }
        try {
            return delegating.matches(rawPassword, encodedPassword);
        } catch (RuntimeException malformed) {
            return false;
        }
    }

    @Override
    public boolean upgradeEncoding(String encodedPassword) {
        if (encodedPassword == null || encodedPassword.isEmpty()) {
            return true;
        }
        try {
            return delegating.upgradeEncoding(encodedPassword);
        } catch (RuntimeException malformed) {
            return true;
        }
    }

    /**
     * Handles unprefixed legacy values. Spring's default DelegatingPasswordEncoder
     * normally rejects them because they have no {id} prefix.
     */
    private static final class LegacyPasswordEncoder implements PasswordEncoder {
        private final Argon2PasswordEncoder argon2;
        private final BCryptPasswordEncoder bcrypt = new BCryptPasswordEncoder(10);

        private LegacyPasswordEncoder(Argon2PasswordEncoder argon2) {
            this.argon2 = argon2;
        }

        @Override
        public String encode(CharSequence rawPassword) {
            return argon2.encode(rawPassword);
        }

        @Override
        public boolean matches(CharSequence rawPassword, String encodedPassword) {
            if (encodedPassword.startsWith("$2")) {
                return bcrypt.matches(rawPassword, encodedPassword);
            }
            if (encodedPassword.startsWith("$argon2")) {
                return argon2.matches(rawPassword, encodedPassword);
            }
            return false;
        }

        @Override
        public boolean upgradeEncoding(String encodedPassword) {
            return true;
        }
    }
}
