# Production image: one binary, run as `motor serve` or `motor worker`.
FROM golang:1.27.4-bookworm AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/motor ./cmd/motor

ARG NEXTTRACE_VERSION=v1.7.4
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOEXPERIMENT=nojsonv2 GOBIN=/out go install -tags=flavor_tiny \
    -ldflags="-s -w -X github.com/nxtrace/NTrace-core/config.Version=${NEXTTRACE_VERSION}" \
    github.com/nxtrace/NTrace-core@${NEXTTRACE_VERSION} && mv /out/NTrace-core /out/nexttrace

FROM debian:bookworm-slim
# Probe tools for diagnostics; ssh and telnet clients for net-connector.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       ca-certificates tzdata iputils-ping mtr-tiny traceroute iperf3 openssh-client inetutils-telnet \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /var/lib/motor --create-home motor
COPY --from=build /out/motor /out/nexttrace /usr/local/bin/
USER motor
WORKDIR /var/lib/motor
ENV TZ=Asia/Shanghai
EXPOSE 8000 5201-5204
ENTRYPOINT ["motor"]
CMD ["serve"]
