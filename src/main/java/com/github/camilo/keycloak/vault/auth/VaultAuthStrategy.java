package com.github.camilo.keycloak.vault.auth;

/**
 * Strategy interface for authenticating against HashiCorp Vault.
 * Each implementation handles a different authentication method
 * (Token, AppRole, Kubernetes).
 */
public interface VaultAuthStrategy {

    /**
     * Authenticates against Vault and returns a valid client token.
     *
     * @return a valid Vault client token
     * @throws VaultAuthException if authentication fails
     */
    String authenticate() throws VaultAuthException;
}
