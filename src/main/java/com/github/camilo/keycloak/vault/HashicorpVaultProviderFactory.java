package com.github.camilo.keycloak.vault;

import com.github.camilo.keycloak.vault.auth.AppRoleAuthStrategy;
import com.github.camilo.keycloak.vault.auth.KubernetesAuthStrategy;
import com.github.camilo.keycloak.vault.auth.TokenAuthStrategy;
import com.github.camilo.keycloak.vault.auth.VaultAuthStrategy;
import com.github.camilo.keycloak.vault.client.VaultClient;
import com.github.camilo.keycloak.vault.resolver.RealmUnderscoreKeyResolver;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.vault.VaultProvider;
import org.keycloak.vault.VaultProviderFactory;

/**
 * Factory for creating {@link HashicorpVaultProvider} instances.
 * <p>
 * Manages the lifecycle of the {@link VaultClient} and configures
 * the authentication strategy based on environment/configuration.
 * </p>
 *
 * <h3>Configuration Properties (via Keycloak SPI config or environment
 * variables):</h3>
 * <ul>
 * <li>{@code vault-addr} / {@code VAULT_ADDR} — Vault server URL
 * (required)</li>
 * <li>{@code vault-mount-path} / {@code VAULT_MOUNT_PATH} — KV v2 mount path
 * (default: "secret")</li>
 * <li>{@code vault-auth-method} / {@code VAULT_AUTH_METHOD} — Auth method:
 * "token", "approle", "kubernetes" (default: "token")</li>
 * <li>{@code vault-token} / {@code VAULT_TOKEN} — Static token (for "token"
 * auth)</li>
 * <li>{@code vault-role-id} / {@code VAULT_ROLE_ID} — AppRole role ID (for
 * "approle" auth)</li>
 * <li>{@code vault-secret-id} / {@code VAULT_SECRET_ID} — AppRole secret ID
 * (for "approle" auth)</li>
 * <li>{@code vault-k8s-role} / {@code VAULT_K8S_ROLE} — Kubernetes auth role
 * (for "kubernetes" auth)</li>
 * </ul>
 */
public class HashicorpVaultProviderFactory implements VaultProviderFactory {

    private static final Logger LOG = Logger.getLogger(HashicorpVaultProviderFactory.class);

    public static final String PROVIDER_ID = "hashicorp-vault";

    private VaultClient vaultClient;
    private RealmUnderscoreKeyResolver keyResolver;

    @Override
    public VaultProvider create(KeycloakSession session) {
        String realmName = session.getContext().getRealm().getName();
        return new HashicorpVaultProvider(vaultClient, keyResolver, realmName);
    }

    @Override
    public void init(Config.Scope config) {
        String vaultAddr = resolveConfig(config, "vault-addr", "VAULT_ADDR", null);
        if (vaultAddr == null || vaultAddr.isBlank()) {
            throw new IllegalStateException(
                    "Vault address is required. Set 'vault-addr' in SPI config or VAULT_ADDR environment variable.");
        }

        String mountPath = resolveConfig(config, "vault-mount-path", "VAULT_MOUNT_PATH", "secret");
        String authMethod = resolveConfig(config, "vault-auth-method", "VAULT_AUTH_METHOD", "token");

        VaultAuthStrategy authStrategy = createAuthStrategy(config, authMethod, vaultAddr);

        this.vaultClient = new VaultClient(vaultAddr, mountPath, authStrategy);
        this.keyResolver = new RealmUnderscoreKeyResolver();

        LOG.infof("HashiCorp Vault SPI initialized: addr=%s, mount=%s, auth=%s", vaultAddr, mountPath, authMethod);
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // No post-initialization needed
    }

    @Override
    public void close() {
        if (vaultClient != null) {
            vaultClient.close();
            LOG.info("HashiCorp Vault SPI closed");
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    /**
     * Creates the appropriate {@link VaultAuthStrategy} based on the configured
     * auth method.
     */
    private VaultAuthStrategy createAuthStrategy(Config.Scope config, String authMethod, String vaultAddr) {
        switch (authMethod.toLowerCase()) {
            case "token":
                String token = resolveConfig(config, "vault-token", "VAULT_TOKEN", null);
                if (token == null || token.isBlank()) {
                    throw new IllegalStateException(
                            "Vault token is required for 'token' auth. Set 'vault-token' or VAULT_TOKEN.");
                }
                return new TokenAuthStrategy(token);

            case "approle":
                String roleId = resolveConfig(config, "vault-role-id", "VAULT_ROLE_ID", null);
                String secretId = resolveConfig(config, "vault-secret-id", "VAULT_SECRET_ID", null);
                return new AppRoleAuthStrategy(vaultAddr, roleId, secretId);

            case "kubernetes":
                String k8sRole = resolveConfig(config, "vault-k8s-role", "VAULT_K8S_ROLE", null);
                return new KubernetesAuthStrategy(vaultAddr, k8sRole);

            default:
                throw new IllegalStateException("Unknown Vault auth method: " + authMethod
                        + ". Supported: token, approle, kubernetes");
        }
    }

    /**
     * Resolves a configuration value, first checking the Keycloak SPI config,
     * then falling back to an environment variable, and finally to a default value.
     */
    private String resolveConfig(Config.Scope config, String configKey, String envVar, String defaultValue) {
        // 1. Try Keycloak SPI config
        String value = config.get(configKey);
        if (value != null && !value.isBlank()) {
            return value;
        }

        // 2. Try environment variable
        value = System.getenv(envVar);
        if (value != null && !value.isBlank()) {
            return value;
        }

        // 3. Use default
        return defaultValue;
    }
}
