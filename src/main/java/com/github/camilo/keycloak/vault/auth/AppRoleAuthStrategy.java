package com.github.camilo.keycloak.vault.auth;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;

import java.io.StringReader;

/**
 * Authentication strategy using Vault's AppRole method.
 * <p>
 * Recommended for machine-to-machine authentication in production.
 * Uses a RoleID and SecretID to obtain a client token from Vault.
 * </p>
 */
public class AppRoleAuthStrategy implements VaultAuthStrategy {

    private final String vaultAddr;
    private final String roleId;
    private final String secretId;
    private final HttpClient httpClient;

    /**
     * Creates a new AppRoleAuthStrategy.
     *
     * @param vaultAddr the Vault server address (e.g., http://vault:8200)
     * @param roleId    the AppRole Role ID
     * @param secretId  the AppRole Secret ID
     */
    public AppRoleAuthStrategy(String vaultAddr, String roleId, String secretId) {
        this(vaultAddr, roleId, secretId, HttpClient.newHttpClient());
    }

    /**
     * Creates a new AppRoleAuthStrategy with a custom HttpClient (for testing).
     */
    AppRoleAuthStrategy(String vaultAddr, String roleId, String secretId, HttpClient httpClient) {
        if (roleId == null || roleId.isBlank()) {
            throw new VaultAuthException("AppRole role_id must not be null or blank");
        }
        if (secretId == null || secretId.isBlank()) {
            throw new VaultAuthException("AppRole secret_id must not be null or blank");
        }
        this.vaultAddr = vaultAddr;
        this.roleId = roleId;
        this.secretId = secretId;
        this.httpClient = httpClient;
    }

    @Override
    public String authenticate() throws VaultAuthException {
        try {
            String payload = Json.createObjectBuilder()
                    .add("role_id", roleId)
                    .add("secret_id", secretId)
                    .build()
                    .toString();

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(vaultAddr + "/v1/auth/approle/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(payload))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() != 200) {
                throw new VaultAuthException(
                        "AppRole authentication failed with status " + response.statusCode()
                                + ": " + response.body());
            }

            try (JsonReader reader = Json.createReader(new StringReader(response.body()))) {
                JsonObject json = reader.readObject();
                JsonObject auth = json.getJsonObject("auth");
                if (auth == null || !auth.containsKey("client_token")) {
                    throw new VaultAuthException("AppRole response missing auth.client_token");
                }
                return auth.getString("client_token");
            }

        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new VaultAuthException("AppRole authentication request failed", e);
        }
    }
}
