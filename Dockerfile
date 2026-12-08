# secpack — self-contained scanner image.
# Bundles node + npm (live advisory DB) + git + curl + gitleaks. Zero npm runtime deps.
FROM node:22-alpine

# gitleaks (MIT) for content-based secret detection; arch-aware install.
ARG GITLEAKS_VERSION=8.30.1
RUN apk add --no-cache git curl tar \
    && case "$(uname -m)" in \
         x86_64) GL_ARCH=x64 ;; \
         aarch64) GL_ARCH=arm64 ;; \
         armv7l) GL_ARCH=armv7 ;; \
         *) GL_ARCH=x64 ;; \
       esac \
    && curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz" -o /tmp/gl.tgz \
    && tar -xzf /tmp/gl.tgz -C /usr/local/bin gitleaks \
    && chmod +x /usr/local/bin/gitleaks \
    && rm /tmp/gl.tgz \
    && gitleaks version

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
