package com.github.camilo.keycloak.vault.client;

/**
 * Exception thrown when a Vault client operation fails.
 */
public class VaultClientException extends RuntimeException {

    public VaultClientException(String message) {
        super(message);
    }

    public VaultClientException(String message, Throwable cause) {
        super(message, cause);
    }
}
