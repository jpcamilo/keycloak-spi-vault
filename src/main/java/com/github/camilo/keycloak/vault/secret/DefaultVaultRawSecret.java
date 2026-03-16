package com.github.camilo.keycloak.vault.secret;

import org.keycloak.vault.VaultRawSecret;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Optional;

/**
 * Memory-safe implementation of {@link VaultRawSecret}.
 * <p>
 * Stores the secret as a {@link ByteBuffer} and securely overwrites the
 * buffer contents with random bytes when {@link #close()} is called,
 * preventing the secret from persisting in the JVM heap.
 * </p>
 */
public class DefaultVaultRawSecret implements VaultRawSecret {

    /**
     * Returns the secret as a byte array.
     *
     * @return an Optional containing the secret as a byte array
     */
    @Override
    public Optional<byte[]> getAsArray() {
        if (secretBuffer == null) {
            return Optional.empty();
        }
        ByteBuffer readOnly = secretBuffer.asReadOnlyBuffer();
        byte[] array = new byte[readOnly.remaining()];
        readOnly.get(array);
        return Optional.of(array);
    }

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final ByteBuffer secretBuffer;

    /**
     * Creates a new DefaultVaultRawSecret wrapping the given secret bytes.
     *
     * @param secretBytes the raw secret bytes
     */
    public DefaultVaultRawSecret(byte[] secretBytes) {
        if (secretBytes != null) {
            this.secretBuffer = ByteBuffer.allocate(secretBytes.length);
            this.secretBuffer.put(secretBytes);
            this.secretBuffer.flip();
        } else {
            this.secretBuffer = null;
        }
    }

    /**
     * Creates an empty DefaultVaultRawSecret (secret not found).
     */
    public DefaultVaultRawSecret() {
        this.secretBuffer = null;
    }

    @Override
    public Optional<ByteBuffer> get() {
        return Optional.ofNullable(secretBuffer != null ? secretBuffer.asReadOnlyBuffer() : null);
    }

    /**
     * Securely wipes the secret from memory by overwriting the buffer
     * with random bytes.
     */
    @Override
    public void close() {
        if (secretBuffer != null) {
            byte[] randomBytes = new byte[secretBuffer.capacity()];
            SECURE_RANDOM.nextBytes(randomBytes);
            secretBuffer.clear();
            secretBuffer.put(randomBytes);
        }
    }
}
