# Build:  docker build -f deploy/Dockerfile -t ceci .
# Run:    docker run -d -p 8080:8080 -v ceci-data:/data -e CECI_LISTEN=0.0.0.0:8080 ceci
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN mkdir -p ../internal/webui && npm run build

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/webui/dist ./internal/webui/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /ceci ./cmd/ceci && mkdir /data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /ceci /ceci
COPY --from=build --chown=nonroot:nonroot /data /data
ENV CECI_DATA_DIR=/data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/ceci", "serve"]
