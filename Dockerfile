# secpack — self-contained scanner image.
# Bundles node + npm (live advisory DB) + git + curl. Zero npm runtime deps.
FROM node:22-alpine

RUN apk add --no-cache git curl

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
