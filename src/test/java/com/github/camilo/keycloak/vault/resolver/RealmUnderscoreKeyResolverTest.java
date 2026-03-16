package com.github.camilo.keycloak.vault.resolver;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link RealmUnderscoreKeyResolver}.
 */
class RealmUnderscoreKeyResolverTest {

    private RealmUnderscoreKeyResolver resolver;

    @BeforeEach
    void setUp() {
        resolver = new RealmUnderscoreKeyResolver();
    }

    @Test
    @DisplayName("resolve() returns realm/key for simple names")
    void resolve_simpleNames() {
        assertEquals("master/smtp_password", resolver.resolve("master", "smtp_password"));
    }

    @ParameterizedTest(name = "realm ''{0}'' + key ''{1}'' → ''{2}''")
    @CsvSource({
            "master, smtp_password, master/smtp_password",
            "my-realm, ldap_bind, my_realm/ldap_bind",
            "My Realm, secret, my_realm/secret",
            "UPPER, key, upper/key",
            "realm.with.dots, key, realm_with_dots/key",
            "realm@special!, pass, realm_special_/pass",
    })
    @DisplayName("resolve() handles various realm name formats")
    void resolve_variousFormats(String realm, String key, String expected) {
        assertEquals(expected, resolver.resolve(realm, key));
    }

    @Test
    @DisplayName("sanitizeRealm() returns '_default' for null realm")
    void sanitizeRealm_null() {
        assertEquals("_default", resolver.sanitizeRealm(null));
    }

    @Test
    @DisplayName("sanitizeRealm() returns '_default' for blank realm")
    void sanitizeRealm_blank() {
        assertEquals("_default", resolver.sanitizeRealm("  "));
    }

    @Test
    @DisplayName("sanitizeRealm() preserves underscores and alphanumerics")
    void sanitizeRealm_preservesValid() {
        assertEquals("my_realm_123", resolver.sanitizeRealm("my_realm_123"));
    }
}
