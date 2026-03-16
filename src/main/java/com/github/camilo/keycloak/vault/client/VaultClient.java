package com.github.camilo.keycloak.vault.client;

import com.github.camilo.keycloak.vault.auth.VaultAuthStrategy;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;

import org.jboss.logging.Logger;

import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Optional;

/**
 * HTTP client for interacting with the HashiCorp Vault KV v2 REST API.
 * <p>
 * Handles secret retrieval from the KV v2 engine, including versioned secrets.
 * Uses {@link VaultAuthStrategy} to obtain authentication tokens.
 * </p>
 */
public class VaultClient implements AutoCloseable {

    private static final Logger LOG = Logger.getLogger(VaultClient.class);

    private final String vaultAddr;
    private final String mountPath;
    private final VaultAuthStrategy authStrategy;
    private final HttpClient httpClient;

    /**
     * Creates a new VaultClient.
     *
     * @param vaultAddr    the Vault server address (e.g., http://vault:8200)
     * @param mountPath    the KV v2 mount path (e.g., "secret")
     * @param authStrategy the authentication strategy to use
     */
    public VaultClient(String vaultAddr, String mountPath, VaultAuthStrategy authStrategy) {
        this(vaultAddr, mountPath, authStrategy, HttpClient.newHttpClient());
    }

    /**
     * Creates a new VaultClient with a custom HttpClient (for testing).
     */
    VaultClient(String vaultAddr, String mountPath, VaultAuthStrategy authStrategy, HttpClient httpClient) {
        this.vaultAddr = vaultAddr.endsWith("/") ? vaultAddr.substring(0, vaultAddr.length() - 1) : vaultAddr;
        this.mountPath = mountPath;
        this.authStrategy = authStrategy;
        this.httpClient = httpClient;
    }

    /**
     * Reads a secret from Vault KV v2 at the specified path.
     *
     * @param path    the secret path within the KV v2 engine (e.g.,
     *                "master/smtp_password")
     * @param version the secret version to retrieve, or null for the latest version
     * @return an Optional containing the secret value, or empty if the secret is
     *         not found
     * @throws VaultClientException if the request fails or the response is
     *                              unexpected
     */
    public Optional<String> readSecret(String path, Integer version) {
        try {
            String token = authStrategy.authenticate();

            StringBuilder urlBuilder = new StringBuilder()
                    .append(vaultAddr)
                    .append("/v1/")
                    .append(mountPath)
                    .append("/data/")
                    .append(path);

            if (version != null && version > 0) {
                urlBuilder.append("?version=").append(version);
            }

            String url = urlBuilder.toString();
            LOG.debugf("Reading secret from Vault: %s", url);

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .header("X-Vault-Token", token)
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() == 404) {
                LOG.debugf("Secret not found at path: %s", path);
                return Optional.empty();
            }

            if (response.statusCode() == 403) {
                throw new VaultClientException(
                        "Access denied to secret at path '" + path + "'. Check Vault policies.");
            }

            if (response.statusCode() != 200) {
                throw new VaultClientException(
                        "Vault returned status " + response.statusCode()
                                + " for path '" + path + "': " + response.body());
            }

            return parseSecretValue(response.body());

        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw new VaultClientException("Failed to read secret from Vault at path '" + path + "'", e);
        }
    }

    /**
     * Parses the KV v2 JSON response and extracts the "value" field from data.data.
     * <p>
     * KV v2 response format:
     * 
     * <pre>
     * {
     *   "data": {
     *     "data": {
     *       "value": "the-secret"
     *     },
     *     "metadata": { ... }
     *   }
     * }
     * </pre>
     * </p>
     */
    Optional<String> parseSecretValue(String responseBody) {
        try (JsonReader reader = Json.createReader(new StringReader(responseBody))) {
            JsonObject root = reader.readObject();

            JsonObject dataWrapper = root.getJsonObject("data");
            if (dataWrapper == null) {
                LOG.warn("Vault response missing 'data' object");
                return Optional.empty();
            }

            JsonObject data = dataWrapper.getJsonObject("data");
            if (data == null) {
                LOG.warn("Vault response missing 'data.data' object");
                return Optional.empty();
            }

            if (data.containsKey("value")) {
                return Optional.of(data.getString("value"));
            }

            // If there's no "value" key, return the first key's value
            if (!data.isEmpty()) {
                String firstKey = data.keySet().iterator().next();
                LOG.debugf("No 'value' key found, using first key '%s'", firstKey);
                return Optional.of(data.getString(firstKey));
            }

            return Optional.empty();
        }
    }

    @Override
    public void close() {
        // HttpClient does not require explicit close in Java 11+
        LOG.debug("VaultClient closed");
    }
}
