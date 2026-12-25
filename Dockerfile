# syntax=docker/dockerfile:1

# Один Dockerfile, два финальных таргета: панель (web) и агент узла (node).
# Образы собираются из одного и того же кода и отличаются только ENTRYPOINT,
# поэтому версия панели и агента не может разъехаться.

# --- панель ---
FROM golang:1.26-alpine AS panel
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X git.cu3rd.ru/cu3rd/vpn/modules/setting.Version=${VERSION}" \
    -o /out/vpn .

# --- движки ---
# olcrtc: провайдер ktalk живёт только в ветке feat/ktalk-engine форка, поэтому
# версия закреплена SHA в build/engines/go.mod (см. build/engines/README.md).
FROM golang:1.26-alpine AS engines
WORKDIR /engines
COPY build/engines/go.mod build/engines/go.sum ./
RUN go mod download
RUN CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' \
    -o /out/olcrtc github.com/openlibrecommunity/olcrtc/cmd/olcrtc

# hysteria2 — готовый бинарь из релиза.
ARG HYSTERIA_VERSION=app/v2.6.2
RUN apk add --no-cache curl && \
    curl -fsSL -o /out/hysteria \
      "https://github.com/apernet/hysteria/releases/download/${HYSTERIA_VERSION}/hysteria-linux-amd64" && \
    chmod 0755 /out/hysteria

# --- общий рантайм ---
FROM gcr.io/distroless/static-debian12:nonroot AS runtime
COPY --from=panel /out/vpn /app/vpn
COPY --from=engines /out/olcrtc /usr/local/bin/olcrtc
COPY --from=engines /out/hysteria /usr/local/bin/hysteria
# Прод получает БД, OIDC и ключи из env (self-service); здесь только порт.
ENV PORT=8080
EXPOSE 8080

FROM runtime AS web
ENTRYPOINT ["/app/vpn", "web"]

FROM runtime AS node
ENTRYPOINT ["/app/vpn", "node"]
