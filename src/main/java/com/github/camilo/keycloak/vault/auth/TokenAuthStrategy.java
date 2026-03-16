package com.github.camilo.keycloak.vault.auth;

/**
 * Authentication strategy using a static Vault token.
 * <p>
 * This is the simplest authentication method, suitable for development
 * and testing environments. The token is provided directly via configuration.
 * </p>
 */
public class TokenAuthStrategy implements VaultAuthStrategy {

    private final String token;

    /**
     * Creates a new TokenAuthStrategy with the given static token.
     *
     * @param token the Vault client token
     */
    public TokenAuthStrategy(String token) {
        if (token == null || token.isBlank()) {
            throw new VaultAuthException("Vault token must not be null or blank");
        }
        this.token = token;
    }

    @Override
    public String authenticate() {
        return token;
    }
}
