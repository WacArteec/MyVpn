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

# xray-core (VLESS + Reality) — релизный архив: распаковка даёт статический
# бинарь без CGO, поэтому в distroless он работает как есть. Версия закреплена
# ARG-ом: api stats (gRPC) читает клиент панели, и разъезд версий тут не нужен.
ARG XRAY_VERSION=v26.12.22
RUN apk add --no-cache curl unzip && \
    curl -fsSL -o /tmp/xray.zip \
      "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/Xray-linux-64.zip" && \
    unzip -q /tmp/xray.zip -d /tmp/xray && \
    install -m 0755 /tmp/xray/xray /out/xray && \
    rm -rf /tmp/xray.zip /tmp/xray

# --- общий рантайм ---
FROM gcr.io/distroless/static-debian12:nonroot AS runtime
COPY --from=panel /out/vpn /app/vpn
COPY --from=engines /out/olcrtc /usr/local/bin/olcrtc
COPY --from=engines /out/hysteria /usr/local/bin/hysteria
COPY --from=engines /out/xray /usr/local/bin/xray
# Прод получает БД, OIDC и ключи из env (self-service); здесь только порт.
ENV PORT=8080
EXPOSE 8080

FROM runtime AS web
ENTRYPOINT ["/app/vpn", "web"]

FROM runtime AS node
ENTRYPOINT ["/app/vpn", "node"]
