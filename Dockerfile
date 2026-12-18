# syntax=docker/dockerfile:1
# =====================================================================
# Sesi 14 - image accounting-appsec-service
#   docker build -t accounting-appsec-service:1.0 .
# Hardening: multi-stage (tanpa JDK/Maven di runtime), JRE alpine, user non-root,
# profil prod (Swagger mati, actuator di port 8085 internal). Image di-scan Trivy di CI sebelum push.
# =====================================================================
FROM maven:3.10.0-eclipse-temurin-25 AS build
WORKDIR /src
COPY pom.xml .
RUN --mount=type=cache,target=/root/.m2 mvn -q -B dependency:go-offline
COPY src ./src
RUN --mount=type=cache,target=/root/.m2 mvn -q -B package -DskipTests
RUN java -Djarmode=tools -jar target/app.jar extract --layers --launcher --destination target/extracted

FROM eclipse-temurin:25-jre-alpine AS runtime
LABEL org.opencontainers.image.title="accounting-appsec-service" \
      org.opencontainers.image.source="https://github.com/hendisantika/belajar-sesi14"
WORKDIR /app
# Patch paket OS (busybox, openssl, ...) yang tertinggal di base image: Trivy menemukan 15 CVE HIGH yang sudah
# ada perbaikannya (issue #11). Base image tetap dipantau Dependabot.
RUN apk upgrade --no-cache && addgroup -S app && adduser -S app -G app
COPY --from=build --chown=app:app /src/target/extracted/dependencies/ ./
COPY --from=build --chown=app:app /src/target/extracted/spring-boot-loader/ ./
COPY --from=build --chown=app:app /src/target/extracted/snapshot-dependencies/ ./
COPY --from=build --chown=app:app /src/target/extracted/application/ ./
USER app

# 8084 = API (lewat Ingress), 8085 = actuator (hanya jaringan internal / probe)
EXPOSE 8084 8085
ENV SPRING_PROFILES_ACTIVE=prod \
    JAVA_TOOL_OPTIONS="-XX:+UseG1GC -XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError"
HEALTHCHECK --interval=30s --timeout=3s --start-period=40s \
  CMD wget -qO- http://127.0.0.1:8085/actuator/health/liveness || exit 1

ENTRYPOINT ["java", "org.springframework.boot.loader.launch.JarLauncher"]
