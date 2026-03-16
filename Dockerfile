# ============================================
# Stage 1: Build the SPI JAR
# ============================================
FROM maven:3.9-eclipse-temurin-17 AS build

WORKDIR /app

# Copy POM first for dependency caching
COPY pom.xml .
RUN mvn dependency:go-offline -B

# Copy source and build
COPY src ./src
RUN mvn clean package -DskipTests -B

# ============================================
# Stage 2: Keycloak with custom SPI provider
# ============================================
FROM quay.io/keycloak/keycloak:24.0 AS runtime

# Copy the SPI JAR to Keycloak providers directory
COPY --from=build /app/target/keycloak-spi-vault-1.0.0.jar /opt/keycloak/providers/

# Build Keycloak with the new provider
RUN /opt/keycloak/bin/kc.sh build

ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
