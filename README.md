# Keycloak HashiCorp Vault SPI Provider

Este proyecto implementa un Custom Vault SPI Provider para Keycloak que se integra directamente con el motor KV v2 de HashiCorp Vault. Permite que Keycloak recupere secretos (como contraseñas SMTP o Bind DN de LDAP) de forma dinámica desde Vault.

## Características

- Integración con su motor KV v2 de HashiCorp Vault.
- Soporte para autenticación vía Token.
- Implementación de `VaultProvider` y `VaultProviderFactory`.
- Manejo seguro de secretos en memoria (`VaultRawSecret`).
- Selección de secretos basada en el nombre del Realm.

## Requisitos

- Java 17
- Maven
- Keycloak 24.0.0
- HashiCorp Vault (ejecutándose en modo KV v2)

## Estructura del Proyecto

- `src/main/java`: Código fuente del SPI.
- `Dockerfile`: Configuración para construir la imagen de Keycloak con el SPI preinstalado.
- `docker-compose.yml`: Entorno local con Keycloak y Vault listos para pruebas.

## Uso

1. Construir el proyecto:
   ```bash
   mvn clean package
   ```
2. Iniciar el entorno con Docker:
   ```bash
   docker-compose up -d --build
   ```

## Configuración

El SPI se puede configurar a través de las siguientes variables de entorno:

- `VAULT_ADDR`: Dirección del servidor Vault (ej. `http://vault:8200`).
- `VAULT_TOKEN`: Token de acceso a Vault.
- `VAULT_MOUNT_PATH`: Ruta de montaje del motor KV (ej. `secret`).
- `KC_SPI_VAULT_DEFAULT_PROVIDER`: Debe establecerse en `hashicorp-vault`.
