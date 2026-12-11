# THESEUS container image.
#
# Built from the committed tree: vendor/ holds every Go dependency and
# web/dist holds the built UI, so the build needs no network after the base
# images are pulled. The runtime image has no shell, no package manager and
# runs as an unprivileged user.

FROM golang:1.26 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -mod=vendor -trimpath -ldflags "-s -w" -o /out/theseus ./cmd/theseus \
 && mkdir -p /out/data /out/inbox

FROM gcr.io/distroless/static-debian12:nonroot
# MIT for THESEUS; the binary prints its third-party notices with -licenses.
LABEL org.opencontainers.image.title="THESEUS" org.opencontainers.image.licenses="MIT"
COPY --from=build /out/theseus /theseus
# Owned by the nonroot user (65532) so a fresh named volume mounted here is
# writable; the inbox is mounted read-only over /inbox.
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build --chown=65532:65532 /out/inbox /inbox
USER 65532:65532
EXPOSE 8790
# Inside the container the server must listen on all interfaces to be
# reachable through the published port; the flag makes that explicit. The
# port must be published on the host's loopback only (see compose.yaml):
# THESEUS has no authentication.
ENTRYPOINT ["/theseus", "-addr", "0.0.0.0:8790", "-allow-nonloopback-bind", "-data", "/data", "-inbox", "/inbox"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/theseus", "-healthcheck", "-addr", "127.0.0.1:8790"]
