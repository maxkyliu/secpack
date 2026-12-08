# secpack — self-contained scanner image.
# Bundles node + npm (live advisory DB) + git + curl + gitleaks + trivy.
# Zero npm runtime deps. (Semgrep is optional: install with `pip install semgrep`.)
FROM node:22-alpine

# gitleaks (MIT) for content secret detection + trivy (Apache-2.0) for IaC/package
# scanning; arch-aware installs.
ARG GITLEAKS_VERSION=8.30.1
ARG TRIVY_VERSION=0.77.0
RUN apk add --no-cache git curl tar \
    && case "$(uname -m)" in \
         x86_64) GL_ARCH=x64; TV_ARCH=64bit ;; \
         aarch64) GL_ARCH=arm64; TV_ARCH=ARM64 ;; \
         armv7l) GL_ARCH=armv7; TV_ARCH=ARM ;; \
         *) GL_ARCH=x64; TV_ARCH=64bit ;; \
       esac \
    && curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz" -o /tmp/gl.tgz \
    && tar -xzf /tmp/gl.tgz -C /usr/local/bin gitleaks \
    && curl -sSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TV_ARCH}.tar.gz" -o /tmp/tv.tgz \
    && tar -xzf /tmp/tv.tgz -C /usr/local/bin trivy \
    && chmod +x /usr/local/bin/gitleaks /usr/local/bin/trivy \
    && rm /tmp/gl.tgz /tmp/tv.tgz \
    && gitleaks version && trivy --version

WORKDIR /opt/secpack
COPY package.json ./
COPY bin ./bin
COPY src ./src
COPY data ./data

RUN ln -s /opt/secpack/bin/secpack.js /usr/local/bin/secpack \
    && chmod +x /opt/secpack/bin/secpack.js

# Scan a repo mounted at /scan:  docker run --rm -v "$PWD:/scan" secpack scan /scan
WORKDIR /scan
ENTRYPOINT ["secpack"]
CMD ["--help"]
