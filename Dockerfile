# Analysis image. Static analysis only: APKs are never installed or executed.
# Every download is pinned and checksum-verified; versions mirror tools.lock (tests/test_tools_lock.py).
FROM python:3.11-slim-bookworm@sha256:a83ba18aef0f865b1a4a611c2cf460fe446f2795673bbb9fe43be570439e3b39

ARG JADX_VERSION=1.5.6
ARG APKTOOL_VERSION=3.0.3
ARG FLOWDROID_VERSION=2.15.1
ARG SEMGREP_VERSION=1.184.0
ARG ANDROID_PLATFORMS_COMMIT=1e98db1a199e8f7f85541af26bfc27019501b132
ARG ANDROID_PLATFORM_LEVELS="16 17 18 19 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36"

RUN apt-get update && apt-get install -y --no-install-recommends \
      openjdk-17-jdk-headless unzip curl git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# JADX (github.com/skylot/jadx)
RUN curl -fsSL -o /tmp/jadx.zip \
      "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
    && echo "545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974  /tmp/jadx.zip" | sha256sum -c - \
    && unzip -q /tmp/jadx.zip -d /opt/jadx && rm /tmp/jadx.zip \
    && chmod +x /opt/jadx/bin/jadx && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx

# Apktool (github.com/iBotPeaches/Apktool): jar + official Linux wrapper script
RUN curl -fsSL -o /usr/local/bin/apktool.jar \
      "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" \
    && curl -fsSL -o /usr/local/bin/apktool \
      "https://raw.githubusercontent.com/iBotPeaches/Apktool/v${APKTOOL_VERSION}/scripts/linux/apktool" \
    && printf '%s\n' \
      "dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423  /usr/local/bin/apktool.jar" \
      "493a9c98df968a25c373ca9df871ca77730c82954be4959b74e90adaf91a0e77  /usr/local/bin/apktool" \
      | sha256sum -c - \
    && chmod +x /usr/local/bin/apktool

# FlowDroid command-line jar (Maven Central: de.fraunhofer.sit.sse.flowdroid:soot-infoflow-cmd)
RUN mkdir -p /opt/flowdroid && curl -fsSL -o /opt/flowdroid/soot-infoflow-cmd-jar-with-dependencies.jar \
      "https://repo1.maven.org/maven2/de/fraunhofer/sit/sse/flowdroid/soot-infoflow-cmd/${FLOWDROID_VERSION}/soot-infoflow-cmd-${FLOWDROID_VERSION}-jar-with-dependencies.jar" \
    && echo "51dadead47a173c494c2fa4855b1e8bd3b54e702a2c4b5ed58e60153009ae218  /opt/flowdroid/soot-infoflow-cmd-jar-with-dependencies.jar" \
      | sha256sum -c -

# Android platform jars for FlowDroid (github.com/Sable/android-platforms at a pinned commit)
COPY docker/android-platforms.sha256 /opt/android-platforms.sha256
RUN for l in ${ANDROID_PLATFORM_LEVELS}; do \
      mkdir -p /opt/android-platforms/android-$l && \
      curl -fsSL -o /opt/android-platforms/android-$l/android.jar \
        "https://raw.githubusercontent.com/Sable/android-platforms/${ANDROID_PLATFORMS_COMMIT}/android-$l/android.jar" \
      || exit 1; \
    done && sha256sum -c /opt/android-platforms.sha256

RUN pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"

ENV FLOWDROID_JAR=/opt/flowdroid/soot-infoflow-cmd-jar-with-dependencies.jar \
    ANDROID_PLATFORMS=/opt/android-platforms \
    SEMGREP_SEND_METRICS=off \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /work
COPY pyproject.toml README.md ./
COPY egavd ./egavd
RUN pip install --no-cache-dir -e ".[dev]"
