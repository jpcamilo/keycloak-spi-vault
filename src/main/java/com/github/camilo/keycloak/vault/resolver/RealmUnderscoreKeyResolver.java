package com.github.camilo.keycloak.vault.resolver;

/**
 * Resolves Keycloak vault key expressions to HashiCorp Vault paths.
 * <p>
 * Uses the REALM_UNDERSCORE_KEY convention to ensure secret isolation
 * between realms. The realm name has special characters replaced with
 * underscores for path safety.
 * </p>
 * <p>
 * Mapping example:
 * <ul>
 * <li>realm="master", key="smtp_password" → "master/smtp_password"</li>
 * <li>realm="my-realm", key="ldap_bind" → "my_realm/ldap_bind"</li>
 * <li>realm="My Realm!", key="secret" → "my_realm_/secret"</li>
 * </ul>
 * </p>
 */
public class RealmUnderscoreKeyResolver {

    /**
     * Resolves a vault key to a full Vault path using the realm name.
     *
     * @param realmName the Keycloak realm name
     * @param key       the vault secret key
     * @return the full path for the Vault KV v2 engine
     */
    public String resolve(String realmName, String key) {
        String sanitizedRealm = sanitizeRealm(realmName);
        return sanitizedRealm + "/" + key;
    }

    /**
     * Sanitizes the realm name for use as a Vault path segment.
     * Replaces spaces, hyphens, and non-alphanumeric/underscore characters
     * with underscores. Converts to lowercase.
     *
     * @param realmName the original realm name
     * @return the sanitized realm name
     */
    String sanitizeRealm(String realmName) {
        if (realmName == null || realmName.isBlank()) {
            return "_default";
        }
        return realmName.toLowerCase()
                .replaceAll("[^a-z0-9_]", "_");
    }
}
