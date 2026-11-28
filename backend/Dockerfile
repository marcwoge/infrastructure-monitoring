# SPDX-License-Identifier: AGPL-3.0-only
# The build stage runs on the build machine and cross-compiles, so multi-arch images
# (docker buildx --platform linux/amd64,linux/arm64) need no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
ARG TARGETOS=linux
ARG TARGETARCH
RUN LDFLAGS="-s -w -X ironwatch/internal/version.Version=${VERSION} -X ironwatch/internal/version.Commit=${COMMIT} -X ironwatch/internal/version.Date=${DATE}" && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "$LDFLAGS" \
      -o /out/ironwatch-core ./cmd/ironwatch-core && \
    # runner for site collectors and the external watchdog, served by the core
    # under /install/runner/<arch> and /install/watchdog/<arch>
    for arch in amd64 arm64; do \
      for prog in runner watchdog; do \
        CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "$LDFLAGS" \
          -o /out/runner/ironwatch-$prog-linux-$arch ./cmd/ironwatch-$prog || exit 1; \
      done; \
    done

FROM gcr.io/distroless/static-debian12:nonroot
ARG VERSION=dev
LABEL org.opencontainers.image.title="Ironwatch core" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /out/ironwatch-core /ironwatch-core
COPY --from=build /out/runner /runner
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/ironwatch-core"]
