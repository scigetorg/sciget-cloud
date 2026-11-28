FROM quay.io/argoproj/argocd:v3.4.15@sha256:97e0bb4fa9bf296b9507fb41ba6c4e6b8812beaacda41ab006a431df89bb38d2

LABEL org.opencontainers.image.source="https://github.com/scigetorg/sciget-cloud"

ARG SOPS_VER=3.13.3
ARG SOPS_SHA256=e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b
ARG KUBECTL_VER=1.35.3
ARG KUBECTL_SHA256=fd31c7d7129260e608f6faf92d5984c3267ad0b5ead3bced2fe125686e286ad6
ARG HELM_SECRETS_COMMIT=17f32635c842e0ab3116aa10242043fc8bfe5a13 # v4.7.11

ENV HELM_SECRETS_BACKEND="sops" \
    HELM_SECRETS_ALLOWED_BACKENDS="sops" \
    HELM_SECRETS_HELM_PATH="/usr/local/bin/helm" \
    HELM_PLUGINS="/home/argocd/.local/share/helm/plugins/" \
    HELM_SECRETS_WRAPPER_ENABLED="true" \
    HELM_SECRETS_DECRYPT_SECRETS_IN_TMP_DIR="true" \
    HELM_SECRETS_QUIET="true" \
    HELM_SECRETS_VALUES_ALLOW_SYMLINKS="false" \
    HELM_SECRETS_VALUES_ALLOW_ABSOLUTE_PATH="true" \
    HELM_SECRETS_VALUES_ALLOW_PATH_TRAVERSAL="false"

USER root
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL "https://dl.k8s.io/release/v${KUBECTL_VER}/bin/linux/amd64/kubectl" -o /usr/local/bin/kubectl \
    && echo "${KUBECTL_SHA256}  /usr/local/bin/kubectl" | sha256sum -c - \
    && curl -fsSL "https://github.com/getsops/sops/releases/download/v${SOPS_VER}/sops-v${SOPS_VER}.linux.amd64" -o /usr/local/bin/sops \
    && echo "${SOPS_SHA256}  /usr/local/bin/sops" | sha256sum -c - \
    && chmod +x /usr/local/bin/kubectl /usr/local/bin/sops \
    && mkdir -p /home/argocd/.local/share/helm/plugins \
    && chown -R 999:999 /home/argocd/.local

USER 999
RUN git clone --filter=blob:none https://github.com/jkroepke/helm-secrets.git /home/argocd/.local/share/helm/plugins/helm-secrets.git \
    && git -C /home/argocd/.local/share/helm/plugins/helm-secrets.git checkout --detach "${HELM_SECRETS_COMMIT}" \
    && test "$(git -C /home/argocd/.local/share/helm/plugins/helm-secrets.git rev-parse HEAD)" = "${HELM_SECRETS_COMMIT}"

USER root
RUN ln -sf /home/argocd/.local/share/helm/plugins/helm-secrets.git/scripts/wrapper/helm.sh /usr/local/sbin/helm
USER 999
