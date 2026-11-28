# SPDX-License-Identifier: AGPL-3.0-only
# Builds the web UI and serves it through Caddy, which is also the platform gateway.
# The UI is plain static files, so it is built once on the build machine for all platforms.
FROM --platform=$BUILDPLATFORM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM caddy:2.11.9
ARG VERSION=dev
LABEL org.opencontainers.image.title="Ironwatch gateway" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /app/dist /srv
COPY Caddyfile /etc/caddy/Caddyfile
