# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

ARG FEDORA_IMAGE

FROM ${FEDORA_IMAGE} AS python-builder
ARG UV_HTTP_TIMEOUT=120
ENV UV_HTTP_TIMEOUT=${UV_HTTP_TIMEOUT}
RUN dnf install -y python3 python3-rpm uv && dnf clean all
RUN uv venv --python /usr/bin/python3 --system-site-packages /opt/venv

WORKDIR /build
COPY --chmod=a+r runtime.lock ./
RUN uv pip install --no-cache --python /opt/venv/bin/python --only-binary jq \
        --require-hashes -r runtime.lock
COPY --chmod=a+rX pyproject.toml ./
COPY --chmod=a+rX LICENSES/ ./LICENSES/
COPY --chmod=a+rX src/ ./src/
RUN uv pip install --no-cache --python /opt/venv/bin/python --no-deps . \
    && chmod -R a+rX /opt/venv

FROM ${FEDORA_IMAGE} AS runtime
RUN dnf install -y \
        python3 python3-rpm rpm-build systemd-rpm-macros \
        python-rpm-macros python3-rpm-macros pyproject-rpm-macros python3-rpm-generators \
        git libstdc++ libatomic libcurl openssl-libs libseccomp catatonit \
    && dnf clean all \
    && install -d -m 0755 -o 10001 -g 10001 /home/lookout /data /config

COPY --from=python-builder /opt/venv/ /opt/venv/

WORKDIR /app
COPY --chmod=a+r runtime.lock /app/runtime.lock
RUN rpm -qa | LC_ALL=C sort > /app/rpm-manifest.txt && test -s /app/rpm-manifest.txt
COPY --chmod=a+rX catalog/ /app/catalog/
COPY --chmod=a+rX scripts/p1_preflight.py scripts/shadow_reconcile.py /app/scripts/
COPY --chmod=a+rX LICENSES/ /app/LICENSES/

ENV HOME=/home/lookout \
    PATH=/opt/venv/bin:/usr/bin:/bin \
    GIT_TERMINAL_PROMPT=0 \
    PYTHONNOUSERSITE=1 \
    PYTHONDONTWRITEBYTECODE=1

USER 10001:10001
EXPOSE 8080

ARG SOURCE_REVISION
RUN test -n "$SOURCE_REVISION"
LABEL org.opencontainers.image.title="openRuyi Lookout NextGen" \
      org.opencontainers.image.vendor="openRuyi Project" \
      org.opencontainers.image.licenses="MulanPSL-2.0" \
      org.opencontainers.image.revision=${SOURCE_REVISION}

ENTRYPOINT ["/usr/libexec/catatonit/catatonit", "--"]
CMD ["/opt/venv/bin/lookout", "--help"]
