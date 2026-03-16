package com.github.camilo.keycloak.vault;

import com.github.camilo.keycloak.vault.client.VaultClient;
import com.github.camilo.keycloak.vault.resolver.RealmUnderscoreKeyResolver;
import com.github.camilo.keycloak.vault.secret.DefaultVaultRawSecret;

import org.jboss.logging.Logger;
import org.keycloak.vault.VaultProvider;
import org.keycloak.vault.VaultRawSecret;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Custom Keycloak Vault SPI Provider that retrieves secrets from
 * HashiCorp Vault's KV v2 engine.
 * <p>
 * Supports versioned secrets via the syntax {@code key:version}
 * (e.g., {@code smtp_password:2} to retrieve version 2).
 * </p>
 */
public class HashicorpVaultProvider implements VaultProvider {

    private static final Logger LOG = Logger.getLogger(HashicorpVaultProvider.class);

    private final VaultClient vaultClient;
    private final RealmUnderscoreKeyResolver keyResolver;
    private final String realmName;

    /**
     * Creates a new HashicorpVaultProvider.
     *
     * @param vaultClient the Vault HTTP client
     * @param keyResolver the key resolver for realm-based paths
     * @param realmName   the current Keycloak realm name
     */
    public HashicorpVaultProvider(VaultClient vaultClient, RealmUnderscoreKeyResolver keyResolver, String realmName) {
        this.vaultClient = vaultClient;
        this.keyResolver = keyResolver;
        this.realmName = realmName;
    }

    /**
     * Retrieves a secret from HashiCorp Vault.
     * <p>
     * The {@code vaultSecretId} can optionally include a version suffix
     * separated by a colon (e.g., {@code "smtp_password:2"}).
     * </p>
     *
     * @param vaultSecretId the secret identifier, optionally versioned
     * @return a {@link VaultRawSecret} containing the secret value
     */
    @Override
    public VaultRawSecret obtainSecret(String vaultSecretId) {
        String key = vaultSecretId;
        Integer version = null;

        // Parse optional version suffix: "key:version"
        int colonIndex = vaultSecretId.lastIndexOf(':');
        if (colonIndex > 0 && colonIndex < vaultSecretId.length() - 1) {
            String versionStr = vaultSecretId.substring(colonIndex + 1);
            try {
                version = Integer.parseInt(versionStr);
                key = vaultSecretId.substring(0, colonIndex);
                LOG.debugf("Parsed versioned secret: key='%s', version=%d", key, version);
            } catch (NumberFormatException e) {
                // Not a version number, treat entire string as key
                LOG.debugf("Colon found but '%s' is not a version number, using full key", versionStr);
            }
        }

        String vaultPath = keyResolver.resolve(realmName, key);
        LOG.infof("Obtaining secret from Vault path: %s (version: %s)", vaultPath,
                version != null ? version.toString() : "latest");

        try {
            Optional<String> secret = vaultClient.readSecret(vaultPath, version);

            if (secret.isPresent()) {
                LOG.debugf("Secret found at path: %s", vaultPath);
                return new DefaultVaultRawSecret(secret.get().getBytes(StandardCharsets.UTF_8));
            } else {
                LOG.warnf("Secret not found at path: %s", vaultPath);
                return new DefaultVaultRawSecret();
            }
        } catch (Exception e) {
            LOG.errorf(e, "Failed to obtain secret from Vault path: %s", vaultPath);
            return new DefaultVaultRawSecret();
        }
    }

    @Override
    public void close() {
        // Per-request cleanup if needed; VaultClient lifecycle is managed by the
        // Factory
    }
}
