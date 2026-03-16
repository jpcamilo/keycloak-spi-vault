package com.github.camilo.keycloak.vault.auth;

import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;

/**
 * Authentication strategy using Kubernetes Service Account tokens.
 * <p>
 * Ideal when Keycloak is deployed on Kubernetes. Reads the pod's
 * Service Account token from the standard mount path and uses it
 * to authenticate against Vault's Kubernetes auth method.
 * </p>
 */
public class KubernetesAuthStrategy implements VaultAuthStrategy {

    private static final String DEFAULT_TOKEN_PATH =
            "/var/run/secrets/kubernetes.io/serviceaccount/token";

    private final String vaultAddr;
    private final String role;
    private final String tokenPath;
    private final HttpClient httpClient;

    /**
     * Creates a new KubernetesAuthStrategy.
     *
     * @param vaultAddr the Vault server address
     * @param role      the Vault Kubernetes auth role name
     */
    public KubernetesAuthStrategy(String vaultAddr, String role) {
        this(vaultAddr, role, DEFAULT_TOKEN_PATH, HttpClient.newHttpClient());
    }

    /**
     * Creates a new KubernetesAuthStrategy with custom token path and HttpClient (for testing).
     */
    KubernetesAuthStrategy(String vaultAddr, String role, String tokenPath, HttpClient httpClient) {
        if (role == null || role.isBlank()) {
            throw new VaultAuthException("Kubernetes auth role must not be null or blank");
        }
        this.vaultAddr = vaultAddr;
        this.role = role;
        this.tokenPath = tokenPath;
        this.httpClient = httpClient;
    }

    @Override
    public String authenticate() throws VaultAuthException {
        try {
            String jwt = Files.readString(Path.of(tokenPath)).trim();

            String payload = Json.createObjectBuilder()
                    .add("jwt", jwt)
                    .add("role", role)
                    .build()
                    .toString();

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(vaultAddr + "/v1/auth/kubernetes/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(payload))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() != 200) {
                throw new VaultAuthException(
                        "Kubernetes authentication failed with status " + response.statusCode()
                                + ": " + response.body());
            }

            try (JsonReader reader = Json.createReader(new StringReader(response.body()))) {
                JsonObject json = reader.readObject();
                JsonObject auth = json.getJsonObject("auth");
                if (auth == null || !auth.containsKey("client_token")) {
                    throw new VaultAuthException("Kubernetes auth response missing auth.client_token");
                }
                return auth.getString("client_token");
            }

        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new VaultAuthException("Kubernetes authentication request failed", e);
        }
    }
}
