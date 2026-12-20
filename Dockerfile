# Stage 1: 在构建宿主机原生架构 (BUILDPLATFORM) 拉取 CA 证书与时区数据，无需 QEMU 即可支持跨架构打包
FROM --platform=$BUILDPLATFORM alpine:3.21 AS deps
RUN apk add --no-cache ca-certificates tzdata

# Stage 2: 目标架构运行镜像 (仅 COPY，无 RUN 指令，跨架构构建无需 QEMU)
FROM --platform=$TARGETPLATFORM alpine:3.21

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG TARGETVARIANT=""

WORKDIR /app

COPY --from=deps /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=deps /usr/share/zoneinfo /usr/share/zoneinfo
COPY template /app/template
COPY config.example.json /app/config.example.json
COPY bin/${TARGETOS}_${TARGETARCH}${TARGETVARIANT}/dn42-autopeer /app/dn42-autopeer

VOLUME ["/app/userdata"]
EXPOSE 8080

ENTRYPOINT ["/app/dn42-autopeer"]
CMD ["-c", "/app/config.json"]
