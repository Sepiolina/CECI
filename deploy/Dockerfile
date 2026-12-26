# CECI from source, for any machine with Docker:
#   docker build -f deploy/Dockerfile -t ceci .
#   docker run -d --name ceci -p 8080:8080 -p 8443:8443 -v ceci-data:/data ceci
#   docker cp ceci:/data/initial-admin-password . && cat initial-admin-password   (no shell in the image)
# Released images (built by GoReleaser from deploy/Dockerfile.release) are at
#   ghcr.io/sepiolina/ceci:<version>
# Images are pinned to exact contents. To update one: docker pull <name>:<tag>
# and put the digest it prints here (and in Dockerfile.release).
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN mkdir -p ../internal/webui && npm run build

FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/webui/dist ./internal/webui/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /ceci ./cmd/ceci && mkdir /data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG VERSION=dev
LABEL org.opencontainers.image.title="CECI" \
      org.opencontainers.image.description="Configs, key-value data and certificates for your apps, in one binary" \
      org.opencontainers.image.source="https://github.com/Sepiolina/CECI" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /ceci /ceci
COPY --from=build --chown=nonroot:nonroot /data /data
# Everything lives in /data: database, master key, backups. Mount a volume
# there, and keep a copy of /data/master.key somewhere else.
ENV CECI_DATA_DIR=/data \
    CECI_LISTEN=0.0.0.0:8080 \
    CECI_MTLS_LISTEN=0.0.0.0:8443
VOLUME /data
EXPOSE 8080 8443
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["/ceci", "health"]
ENTRYPOINT ["/ceci"]
CMD ["serve"]
