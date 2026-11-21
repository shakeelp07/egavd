# Analysis image. Static analysis only: APKs are never installed or executed.
# M0 task: pin every version below, download with checksums, and record them in tools.lock.
FROM eclipse-temurin:17-jdk-jammy

ARG JADX_VERSION=PIN_ME
ARG APKTOOL_VERSION=PIN_ME
ARG FLOWDROID_VERSION=PIN_ME

RUN apt-get update && apt-get install -y --no-install-recommends \
      python3.11 python3.11-venv python3-pip unzip curl git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# JADX (GitHub releases: skylot/jadx)
# RUN curl -fsSL -o /tmp/jadx.zip https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip \
#   && echo "<sha256>  /tmp/jadx.zip" | sha256sum -c - && unzip /tmp/jadx.zip -d /opt/jadx && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx

# Apktool (jar + wrapper script, apktool.org / GitHub iBotPeaches/Apktool)
# RUN ...

# FlowDroid command-line jar (GitHub secure-software-engineering/FlowDroid releases)
# plus android platform jars (GitHub Sable/android-platforms), mounted or copied to /opt/android-platforms
# RUN ...

RUN python3.11 -m pip install --no-cache-dir semgrep

WORKDIR /work
COPY pyproject.toml ./
COPY egavd ./egavd
RUN python3.11 -m pip install --no-cache-dir -e ".[dev]"

ENV FLOWDROID_JAR=/opt/flowdroid/soot-infoflow-cmd-jar-with-dependencies.jar \
    ANDROID_PLATFORMS=/opt/android-platforms
