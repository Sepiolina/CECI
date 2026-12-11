# CECI from source, for any machine with Docker:
#   docker build -f deploy/Dockerfile -t ceci .
#   docker run -d --name ceci -p 8080:8080 -p 8443:8443 -v ceci-data:/data ceci
#   docker cp ceci:/data/initial-admin-password . && cat initial-admin-password   (no shell in the image)
# Released images (built by GoReleaser from deploy/Dockerfile.release) are at
#   ghcr.io/sepiolina/ceci:<version>
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN mkdir -p ../internal/webui && npm run build

FROM golang:1.26-alpine AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/webui/dist ./internal/webui/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /ceci ./cmd/ceci && mkdir /data

FROM gcr.io/distroless/static-debian12:nonroot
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
