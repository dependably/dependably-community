# syntax=docker/dockerfile:1
# image-registry-ok: RUN --mount=type=secret needs the external frontend, and this directive
# must keep resolving from docker.io for local and GitHub builds that have no mirror. The
# GitLab publish-image job overrides it with --build-arg BUILDKIT_SYNTAX at the mirrored
# digest. The marker sits below the directive because a parser directive is only honoured on
# line 1 — a comment above it silently disables it.
# Private-registry credentials enter the build only as a BuildKit secret
# (id=registry_key) mounted at /run/secrets/registry_key for the duration of the
# RUN steps that need them — never as an ARG, which would persist in layer
# metadata/history and builder cache. The non-secret REGISTRY_URL stays an ARG.

# Base image refs are build ARGs so CI can rewrite them to the private registry's
# pull-through mirror (path-flattened, e.g. mcr.microsoft.com/dotnet/sdk becomes
# ${DEP_IMAGE_REGISTRY}/dotnet/sdk) via --build-arg, keeping base-layer pulls off
# public registries. Declared before the first FROM (global scope) so the FROM
# lines below can reference them; the defaults are the current public refs,
# digest-pinned, so a plain `docker build` with no build-args (local compose, a
# fork build with no mirror access, the GitHub Actions workflow) is unaffected.
# image-registry-ok: these defaults are the public refs a mirrorless build needs; the GitLab
# pipeline overrides all three with --build-arg pointing at the mirror.
ARG NODE_IMAGE=node:26-alpine@sha256:86e5f875d14818ce8131f24a3e8936c20694140045b8f03b645e60534852424e
ARG SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:11.0-alpine@sha256:92a0af16d2c12d44bcbac29e985153764654e7242a42f3627cb5e03aa0a71a73
ARG RUNTIME_IMAGE=mcr.microsoft.com/dotnet/runtime-deps:11.0-alpine@sha256:2e83f615eba9c3f3cdb95d0ea6599ac427589c9cdb1eeb79132954b2dca9a18f

# Frontend build stage. Pinned to the build platform: the emitted wwwroot assets
# and SBOM are architecture-independent, so this stage runs node/esbuild natively
# on the builder instead of under QEMU emulation for the non-native target arch
# (esbuild's native binary aborts with SIGILL under QEMU).
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS frontend
WORKDIR /web
# web/.npmrc is copied alongside the manifests, BEFORE `npm ci` — it carries
# `ignore-scripts=true`, the control that stops dependency lifecycle scripts
# (preinstall/install/postinstall) executing during the install that produces the
# shipped bundle. Copying it with the rest of web/ after `npm ci` would leave the
# release build as the one place the control is absent.
COPY web/package*.json web/.npmrc ./
ARG REGISTRY_URL=
# .npmrc (containing the auth token) is written, used, and removed within a single
# RUN so no layer ever contains the credential. The generated /root/.npmrc repeats
# ignore-scripts so the control survives even if the project file is not present,
# `npm ci --ignore-scripts` states it on the command line, and the assertion below
# fails the build loudly rather than silently installing with scripts enabled.
# hadolint ignore=DL4006
RUN --mount=type=secret,id=registry_key \
    if [ -n "$REGISTRY_URL" ] && [ -s /run/secrets/registry_key ]; then \
      HOST=$(printf '%s' "$REGISTRY_URL" | sed -E 's|^https?://||; s|/.*||'); \
      printf 'registry=%s/npm/\n//%s/npm/:_authToken=%s\nfund=false\nignore-scripts=true\n' \
        "$REGISTRY_URL" "$HOST" "$(cat /run/secrets/registry_key)" > /root/.npmrc; \
    fi && \
    if [ "$(npm config get ignore-scripts)" != "true" ]; then \
      echo "ERROR: npm ignore-scripts is not enabled — refusing to run npm ci with dependency lifecycle scripts live." >&2; \
      exit 1; \
    fi && \
    npm ci --ignore-scripts && \
    rm -f /root/.npmrc
COPY web/ ./
# hadolint ignore=DL3059
RUN npm run sbom:prod
# hadolint ignore=DL3059
RUN npm run build

# Backend build stage — restore, generate backend SBOM, publish.
# Pinned to the build platform: every step here is a cross-compile driven by the
# RID derived from TARGETARCH below, so the SDK itself never needs to match the
# target architecture. Without the pin buildx resolves this stage to
# TARGETPLATFORM, which runs restore/publish under QEMU on the non-native leg —
# roughly 15x slower for the same output.
FROM --platform=$BUILDPLATFORM ${SDK_IMAGE} AS build
WORKDIR /src

COPY Dependably.sln .
# MSBuild auto-imports Directory.Build.props by walking up from the project
# directory, so the publish step below deliberately passes no -p:Version: the
# shipped assembly version is always exactly what this file says, for every build
# — CI-tagged, CI-main-push, or a bare local `docker build` with no --build-arg —
# with no second version to keep in sync.
COPY Directory.Build.props .
COPY src/Dependably/Dependably.csproj src/Dependably/
COPY src/Dependably.Core/Dependably.Core.csproj src/Dependably.Core/
COPY src/Dependably.Management/Dependably.Management.csproj src/Dependably.Management/
ARG TARGETARCH
ARG REGISTRY_URL=
# NuGet.Config carries only the (non-secret) source URL. The feed credential is
# surfaced per-step via NuGet's NuGetPackageSourceCredentials_<source> environment
# convention from the secret mount, so it exists only inside each RUN that restores.
RUN if [ -n "$REGISTRY_URL" ]; then \
      { \
        echo '<?xml version="1.0" encoding="utf-8"?>'; \
        echo '<configuration>'; \
        echo '  <packageSources>'; \
        echo '    <clear />'; \
        echo "    <add key=\"dependably\" value=\"${REGISTRY_URL}/nuget/v3/index.json\" />"; \
        echo '  </packageSources>'; \
        echo '</configuration>'; \
      } > /src/NuGet.Config; \
    fi
COPY src/Dependably/packages.lock.json src/Dependably/
COPY src/Dependably.Core/packages.lock.json src/Dependably.Core/
COPY src/Dependably.Management/packages.lock.json src/Dependably.Management/
# Two restores, deliberately. The first is RID-less and LOCKED: it resolves the whole
# managed graph against the committed packages.lock.json, failing on a version the lock
# file does not pin (NU1004) or on package bytes whose content hash does not match it
# (NU1403) — from the same feed the RID restore below uses. NuGet's locked mode requires
# the lock file's runtime-identifier set to equal the project's, so it cannot be layered
# onto a `-r <rid>` restore; running it first pins the graph, which the RID restore then
# reuses out of the already-populated global packages folder. The RID target adds no
# package identity the RID-less target does not already pin, so coverage is complete.
# RestoreLockedMode is set explicitly rather than by exporting CI=true, which would also
# flip TreatWarningsAsErrors for a compilation CI never runs in this shape.
RUN --mount=type=secret,id=registry_key \
    if [ -s /run/secrets/registry_key ]; then \
      NUGET_CREDS="Username=ci;Password=$(cat /run/secrets/registry_key)"; \
      export NuGetPackageSourceCredentials_dependably="$NUGET_CREDS"; \
    fi && \
    case "$TARGETARCH" in \
      amd64) echo linux-musl-x64 ;; \
      *) echo linux-musl-arm64 ;; \
    esac > /tmp/rid && \
    RID=$(cat /tmp/rid) && \
    dotnet restore src/Dependably/Dependably.csproj -p:RestoreLockedMode=true && \
    dotnet restore src/Dependably/Dependably.csproj -r "$RID"
RUN --mount=type=secret,id=registry_key \
    if [ -s /run/secrets/registry_key ]; then \
      NUGET_CREDS="Username=ci;Password=$(cat /run/secrets/registry_key)"; \
      export NuGetPackageSourceCredentials_dependably="$NUGET_CREDS"; \
    fi && \
    dotnet tool install CycloneDX --tool-path /tools && \
    /tools/dotnet-CycloneDX src/Dependably/Dependably.csproj \
        -o /sboms -fn sbom-backend.json -F json -spv 1.6 \
        --exclude-dev

COPY src/Dependably/ src/Dependably/
COPY src/Dependably.Core/ src/Dependably.Core/
COPY src/Dependably.Management/ src/Dependably.Management/
COPY skills/ skills/
COPY --from=frontend /src/Dependably.Management/wwwroot/ src/Dependably.Management/wwwroot/
RUN --mount=type=secret,id=registry_key \
    if [ -s /run/secrets/registry_key ]; then \
      NUGET_CREDS="Username=ci;Password=$(cat /run/secrets/registry_key)"; \
      export NuGetPackageSourceCredentials_dependably="$NUGET_CREDS"; \
    fi && \
    RID=$(cat /tmp/rid) && \
    dotnet publish src/Dependably/Dependably.csproj \
    -c Release \
    -r "$RID" \
    --self-contained true \
    -o /app/publish

# Symbols export stage — a filesystem holding only the portable PDBs this compilation
# produced, extracted via `docker buildx build --target symbols --output
# type=local,dest=<dir>`. Derived from the `build` stage's own layer rather than a fresh
# `dotnet publish`, so the PDB signatures it exports are the exact ones baked into the
# assemblies the runtime image ships below — a second publish invocation would mint new
# PDB GUIDs and leave every symbol permanently unresolvable with no visible failure.
FROM scratch AS symbols
COPY --from=build /app/publish/*.pdb /

# Publish output with the PDBs stripped, derived from the same `build` stage layer as
# the `symbols` export above rather than a second publish, so the assemblies this image
# ships and the PDBs `symbols` exports come from one compilation.
FROM build AS publish-no-symbols
RUN rm -f /app/publish/*.pdb

# Notices stage — combines both CycloneDX SBOMs, plus the curated fragment for source
# vendored directly from an upstream repository (dotnet-CycloneDX only scans the NuGet
# dependency graph and never sees it — see sbom-vendored.json's own metadata.component
# description), into a curated attribution file. Pinned to the build platform for the
# same reason as the frontend stage: it runs node over architecture-independent JSON,
# so emulation buys nothing and risks SIGILL.
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS notices
WORKDIR /work
COPY build/extract-notices.mjs build/sbom-vendored.json ./
COPY --from=frontend /web/sbom-frontend-prod.json ./
COPY --from=build /sboms/sbom-backend.json ./
RUN node extract-notices.mjs sbom-backend.json sbom-frontend-prod.json sbom-vendored.json > notices.json

# Runtime stage — minimal native deps image
FROM ${RUNTIME_IMAGE} AS final
WORKDIR /app

ARG REGISTRY_URL=
# apk fetches route through the private registry's apk pull-through proxy when
# REGISTRY_URL and the registry_key secret are present (CI builds): the dl-cdn
# prefix in /etc/apk/repositories is rewritten to the private host for the
# duration of apk add, then restored, all within this one RUN so neither the
# credential nor the private host survives in the shipped layer. An empty
# REGISTRY_URL or an absent secret leaves the default dl-cdn.alpinelinux.org
# mirror in place, so the build succeeds unmodified for public/fork checkouts.
# With credentials present the proxy is the only apk source: a proxied apk add
# that does not resolve (proxy down, apk ecosystem not served, index cold) fails
# the build rather than falling back to dl-cdn, so a credentialed build never
# reaches the public mirror and a proxy regression surfaces here instead of
# being papered over. A build that must proceed with the registry down is a
# mirrorless build: run it with REGISTRY_URL and the secret unset.
# tzdata is not optional cosmetics: .NET resolves IANA zones by reading
# /usr/share/zoneinfo, and the runtime-deps base ships none. Without it
# TimeZoneInfo.TryFindSystemTimeZoneById rejects every zone, so the per-user and
# per-org display-timezone preferences validate to 400 and every timestamp renders
# UTC. The zone probe after the install is what keeps that from regressing: dropping
# the package leaves apk exiting 0, so only an explicit check fails the build.
# hadolint ignore=DL3018,DL4006
RUN --mount=type=secret,id=registry_key \
    if [ -n "$REGISTRY_URL" ] && [ -s /run/secrets/registry_key ]; then \
      cp /etc/apk/repositories /etc/apk/repositories.orig && \
      SCHEME=$(printf '%s' "$REGISTRY_URL" | sed -E 's|^(https?)://.*|\1|') && \
      HOST=$(printf '%s' "$REGISTRY_URL" | sed -E 's|^https?://||; s|/.*||') && \
      sed -E -i "s|https://dl-cdn\.alpinelinux\.org/alpine|${SCHEME}://ci:$(cat /run/secrets/registry_key)@${HOST}/apk|" /etc/apk/repositories; \
      if ! apk add --no-cache sqlite-libs icu-libs tzdata; then \
        echo "ERROR: apk proxy at ${REGISTRY_URL} did not serve sqlite-libs icu-libs tzdata; refusing to fall back to dl-cdn.alpinelinux.org" >&2; \
        exit 1; \
      fi; \
      mv /etc/apk/repositories.orig /etc/apk/repositories; \
    else \
      apk add --no-cache sqlite-libs icu-libs tzdata; \
    fi && \
    for zone in UTC America/Toronto Europe/Paris; do \
      [ -f "/usr/share/zoneinfo/$zone" ] || { \
        echo "ERROR: the tz database does not provide $zone. Without it .NET resolves only UTC, every IANA zone is rejected as unrecognised, and the display-timezone preference is silently inert. Refusing to build a UTC-only image." >&2; \
        exit 1; \
      }; \
    done && \
    addgroup -S dependably && adduser -S dependably -G dependably && \
    mkdir -p /data && chown dependably:dependably /data

ENV DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=false
# Named user: existing /data volumes are owned by its system-assigned uid, so a numeric
# USER would not be safe to introduce without a migration.
# hadolint ignore=DL3066
USER dependably

ARG VERSION=0.1.0
LABEL org.opencontainers.image.source="https://github.com/dependably/dependably-community" \
      org.opencontainers.image.title="dependably" \
      org.opencontainers.image.description="Self-hosted private artifact repository for npm, PyPI, and NuGet" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"

COPY --from=publish-no-symbols --chown=dependably:dependably /app/publish/ .
COPY --from=notices --chown=dependably:dependably /work/notices.json ./notices.json

EXPOSE 8080

# start-period covers the schema apply, not a normal boot. Applying a release's one-time
# migrations against a large database is unbounded work that runs before /ready answers, and a
# migration body is recorded in the ledger only once it completes — so a supervisor that kills the
# container on a failed liveness probe mid-apply loses the whole pass and repeats it on the next
# start, indefinitely. The grace is sized for the apply; steady-state boot answers in seconds.
HEALTHCHECK --interval=10s --timeout=5s --start-period=15m --retries=3 \
    CMD ["/bin/sh", "-c", "wget -qO- http://localhost:8080/ready || exit 1"]

VOLUME ["/data"]

ENTRYPOINT ["./Dependably"]
