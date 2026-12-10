# Spring Security adapter

`KadavucholPasswordEncoder` is a Spring Security `PasswordEncoder` that creates
prefixed Argon2id values (`{argon2}$argon2id$...`) and verifies existing
`{argon2}`, `{bcrypt}`, `{pbkdf2}`, and unprefixed bcrypt/Argon2 hashes.

It uses Spring Security's shipped implementations and Bouncy Castle; it does not
implement Argon2 itself.

## Dependency

```xml
<dependency>
  <groupId>org.springframework.security</groupId>
  <artifactId>spring-security-crypto</artifactId>
  <version>6.4.5</version>
</dependency>
<dependency>
  <groupId>org.bouncycastle</groupId>
  <artifactId>bcprov-jdk18on</artifactId>
  <version>1.80</version>
</dependency>
```

The included `pom.xml` builds and tests the adapter on its own:

```bash
mvn -f adapters/spring/pom.xml test
```

## Register the encoder

```java
import dev.kadavuchol.spring.KadavucholPasswordEncoder;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.password.PasswordEncoder;

@Bean
PasswordEncoder passwordEncoder() {
    return new KadavucholPasswordEncoder();
}
```

The defaults are 64 MiB, three iterations, four lanes, a 16-byte salt, and a
32-byte hash. Each login allocates about 64 MiB while hashing, so size the web
worker pool and memory limits for the expected login concurrency.

## Upgrade after a successful login

`upgradeEncoding()` is true for legacy bcrypt, legacy PBKDF2, and unprefixed
values. Expose a `UserDetailsPasswordService` so Spring's authentication
provider can write the replacement after `matches()` succeeds:

```java
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsPasswordService;

@Bean
UserDetailsPasswordService passwordUpdater(UserRepository repository) {
    return new UserDetailsPasswordService() {
        @Override
        public UserDetails updatePassword(UserDetails user, String newPassword) {
            repository.updatePassword(user.getUsername(), newPassword);
            return new User(user.getUsername(), newPassword, user.getAuthorities());
        }
    };
}
```

The repository method must update the row for the authenticated user. Do not log
the password or the new hash. A failed update should be handled by the
application's normal authentication error and retry path; it must not silently
discard the only copy of the user's credential.

## Before deploying

- Confirm the Bouncy Castle provider works in the production JVM.
- Benchmark the parameters on the production workers; a 64 MiB allocation per
  concurrent login is the limiting factor.
- Keep a database backup and a rollback path.
- Test one non-production account with its old password before migrating all
  accounts.
- Remove the old encoder only after the new hashes are verified in production.
