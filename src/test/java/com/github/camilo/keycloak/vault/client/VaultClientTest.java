package com.github.camilo.keycloak.vault.client;

import com.github.camilo.keycloak.vault.auth.TokenAuthStrategy;
import com.github.camilo.keycloak.vault.auth.VaultAuthStrategy;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * Unit tests for {@link VaultClient}.
 */
@ExtendWith(MockitoExtension.class)
class VaultClientTest {

        @Mock
        private HttpClient httpClient;

        @Mock
        private HttpResponse<String> httpResponse;

        private VaultClient vaultClient;

        @BeforeEach
        void setUp() {
                VaultAuthStrategy auth = new TokenAuthStrategy("test-token");
                vaultClient = new VaultClient("http://vault:8200", "secret", auth, httpClient);
        }

        @Test
        @DisplayName("readSecret returns the secret value from a valid KV v2 response")
        @SuppressWarnings("unchecked")
        void readSecret_returnsValue() throws IOException, InterruptedException {
                String vaultResponse = """
                                {
                                  "data": {
                                    "data": {
                                      "value": "MySMTPSecret123"
                                    },
                                    "metadata": {
                                      "version": 1
                                    }
                                  }
                                }
                                """;

                when(httpResponse.statusCode()).thenReturn(200);
                when(httpResponse.body()).thenReturn(vaultResponse);
                when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                                .thenReturn(httpResponse);

                Optional<String> result = vaultClient.readSecret("master/smtp_password", null);

                assertTrue(result.isPresent());
                assertEquals("MySMTPSecret123", result.get());
        }

    @Test
    @DisplayName("readSecret returns empty for 404 response")
    @SuppressWarnings("unchecked")
    void readSecret_returns404() throws IOException, InterruptedException {
        when(httpResponse.statusCode()).thenReturn(404);
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(httpResponse);

        Optional<String> result = vaultClient.readSecret("master/nonexistent", null);

        assertFalse(result.isPresent());
    }

    @Test
    @DisplayName("readSecret throws exception for 403 response")
    @SuppressWarnings("unchecked")
    void readSecret_throws403() throws IOException, InterruptedException {
        when(httpResponse.statusCode()).thenReturn(403);
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(httpResponse);

        assertThrows(VaultClientException.class,
                () -> vaultClient.readSecret("master/forbidden", null));
    }

    @Test
    @DisplayName("readSecret throws exception for 500 response")
    @SuppressWarnings("unchecked")
    void readSecret_throws500() throws IOException, InterruptedException {
        when(httpResponse.statusCode()).thenReturn(500);
        when(httpResponse.body()).thenReturn("internal server error");
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenReturn(httpResponse);

        assertThrows(VaultClientException.class,
                () -> vaultClient.readSecret("master/error", null));
    }

        @Test
        @DisplayName("readSecret falls back to first key if 'value' key is missing")
        @SuppressWarnings("unchecked")
        void readSecret_fallsBackToFirstKey() throws IOException, InterruptedException {
                String vaultResponse = """
                                {
                                  "data": {
                                    "data": {
                                      "password": "FallbackSecret"
                                    },
                                    "metadata": {
                                      "version": 1
                                    }
                                  }
                                }
                                """;

                when(httpResponse.statusCode()).thenReturn(200);
                when(httpResponse.body()).thenReturn(vaultResponse);
                when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                                .thenReturn(httpResponse);

                Optional<String> result = vaultClient.readSecret("master/custom_key", null);

                assertTrue(result.isPresent());
                assertEquals("FallbackSecret", result.get());
        }

        @Test
        @DisplayName("parseSecretValue handles missing data object")
        void parseSecretValue_missingData() {
                String response = """
                                {
                                  "errors": []
                                }
                                """;

                Optional<String> result = vaultClient.parseSecretValue(response);
                assertFalse(result.isPresent());
        }

        @Test
        @DisplayName("parseSecretValue handles empty data.data object")
        void parseSecretValue_emptyData() {
                String response = """
                                {
                                  "data": {
                                    "data": {},
                                    "metadata": {}
                                  }
                                }
                                """;

                Optional<String> result = vaultClient.parseSecretValue(response);
                assertFalse(result.isPresent());
        }

    @Test
    @DisplayName("readSecret throws VaultClientException on IOException")
    @SuppressWarnings("unchecked")
    void readSecret_throwsOnIOException() throws IOException, InterruptedException {
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new IOException("Connection refused"));

        assertThrows(VaultClientException.class,
                () -> vaultClient.readSecret("master/key", null));
    }
}
