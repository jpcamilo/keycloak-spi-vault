package com.github.camilo.keycloak.vault;

import com.github.camilo.keycloak.vault.client.VaultClient;
import com.github.camilo.keycloak.vault.resolver.RealmUnderscoreKeyResolver;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.vault.VaultRawSecret;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/**
 * Unit tests for {@link HashicorpVaultProvider}.
 */
@ExtendWith(MockitoExtension.class)
class HashicorpVaultProviderTest {

    @Mock
    private VaultClient vaultClient;

    private HashicorpVaultProvider provider;

    @BeforeEach
    void setUp() {
        RealmUnderscoreKeyResolver keyResolver = new RealmUnderscoreKeyResolver();
        provider = new HashicorpVaultProvider(vaultClient, keyResolver, "master");
    }

    @Test
    @DisplayName("obtainSecret returns the secret value from Vault")
    void obtainSecret_returnsSecretValue() {
        when(vaultClient.readSecret("master/smtp_password", null))
                .thenReturn(Optional.of("MySMTPSecret123"));

        try (VaultRawSecret secret = provider.obtainSecret("smtp_password")) {
            assertTrue(secret.get().isPresent(), "Secret should be present");

            ByteBuffer buffer = secret.get().get();
            byte[] bytes = new byte[buffer.remaining()];
            buffer.get(bytes);
            assertEquals("MySMTPSecret123", new String(bytes, StandardCharsets.UTF_8));
        }

        verify(vaultClient).readSecret("master/smtp_password", null);
    }

    @Test
    @DisplayName("obtainSecret returns empty when secret is not found")
    void obtainSecret_returnsEmptyWhenNotFound() {
        when(vaultClient.readSecret("master/nonexistent", null))
                .thenReturn(Optional.empty());

        try (VaultRawSecret secret = provider.obtainSecret("nonexistent")) {
            assertFalse(secret.get().isPresent(), "Secret should not be present");
        }

        verify(vaultClient).readSecret("master/nonexistent", null);
    }

    @Test
    @DisplayName("obtainSecret parses version from key with colon syntax")
    void obtainSecret_parsesVersionFromKey() {
        when(vaultClient.readSecret("master/smtp_password", 2))
                .thenReturn(Optional.of("OldSecret"));

        try (VaultRawSecret secret = provider.obtainSecret("smtp_password:2")) {
            assertTrue(secret.get().isPresent());

            ByteBuffer buffer = secret.get().get();
            byte[] bytes = new byte[buffer.remaining()];
            buffer.get(bytes);
            assertEquals("OldSecret", new String(bytes, StandardCharsets.UTF_8));
        }

        verify(vaultClient).readSecret("master/smtp_password", 2);
    }

    @Test
    @DisplayName("obtainSecret treats non-numeric colon suffix as part of the key")
    void obtainSecret_nonNumericColonSuffix() {
        when(vaultClient.readSecret("master/my:key:name", null))
                .thenReturn(Optional.of("Value"));

        try (VaultRawSecret secret = provider.obtainSecret("my:key:name")) {
            assertTrue(secret.get().isPresent());
        }

        verify(vaultClient).readSecret("master/my:key:name", null);
    }

    @Test
    @DisplayName("obtainSecret returns empty on VaultClient exception")
    void obtainSecret_returnsEmptyOnException() {
        when(vaultClient.readSecret("master/failing_key", null))
                .thenThrow(new RuntimeException("Connection refused"));

        try (VaultRawSecret secret = provider.obtainSecret("failing_key")) {
            assertFalse(secret.get().isPresent(), "Should return empty on error");
        }
    }

    @Test
    @DisplayName("obtainSecret works with different realm names")
    void obtainSecret_differentRealm() {
        RealmUnderscoreKeyResolver keyResolver = new RealmUnderscoreKeyResolver();
        HashicorpVaultProvider realmProvider = new HashicorpVaultProvider(
                vaultClient, keyResolver, "my-realm");

        when(vaultClient.readSecret("my_realm/ldap_bind", null))
                .thenReturn(Optional.of("LdapPassword"));

        try (VaultRawSecret secret = realmProvider.obtainSecret("ldap_bind")) {
            assertTrue(secret.get().isPresent());
        }

        verify(vaultClient).readSecret("my_realm/ldap_bind", null);
    }
}
