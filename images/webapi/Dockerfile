# OHDSI WebAPI 3.0.2 with a minimal Spring Boot auto-configuration plugin in
# /opt/webapi/plugins/otc-permit-all.jar that permits /user/login/otc when
# security.allowAnonymousAccess=false (working around upstream OHDSI/WebAPI#2597
# in JwtAuthConfig.apiChain where OIDC one-time code redemption returns
# HTTP 401 Unauthorized before reaching LoginController.OTC). Retire this wrapper
# once an upstream WebAPI release fixes OHDSI/WebAPI#2597.

FROM ohdsi/webapi:3.0.2@sha256:2725c110150d85c7946a31cd1a7fd889cdea315aac93610b8afbd2160026903a AS upstream

FROM eclipse-temurin:21-jdk-jammy@sha256:22f88be5b263ffcbe2e2d70eeea13478a6010736146194f0bfb7f68d91d5bbf1 AS builder

WORKDIR /build
COPY --from=upstream /var/lib/ohdsi/webapi/WebAPI.jar /build/WebAPI.jar
COPY src/ /build/src/

RUN set -eux; \
    mkdir -p /build/unpack /build/classes /build/out; \
    (cd /build/unpack && jar xf /build/WebAPI.jar BOOT-INF/classes BOOT-INF/lib); \
    CP="/build/unpack/BOOT-INF/classes:$(find /build/unpack/BOOT-INF/lib -name '*.jar' | tr '\n' ':')"; \
    javac --release 21 -cp "$CP" -d /build/classes \
      /build/src/org/sciget/webapi/OtcPermitAllAutoConfiguration.java; \
    cp -r /build/src/META-INF /build/classes/; \
    jar cf /build/out/otc-permit-all.jar -C /build/classes .

FROM upstream

USER 0
COPY --from=builder --chmod=0644 /build/out/otc-permit-all.jar /opt/webapi/plugins/otc-permit-all.jar
USER 101
