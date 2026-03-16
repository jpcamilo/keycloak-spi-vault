package com.github.camilo.keycloak.vault.auth;

/**
 * Exception thrown when authentication against HashiCorp Vault fails.
 */
public class VaultAuthException extends RuntimeException {

    public VaultAuthException(String message) {
        super(message);
    }

    public VaultAuthException(String message, Throwable cause) {
        super(message, cause);
    }
}
