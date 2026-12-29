# syntax=docker/dockerfile:1
# The binaries come from ../../collector (see build.sh). Nothing is downloaded
# at build time or when a sandbox starts.
FROM scratch
ARG TARGETARCH
COPY --chmod=0755 bin/guard-linux-${TARGETARCH} /opt/condense/guard
COPY --chmod=0644 baseline.json /opt/condense/baseline.json
ENTRYPOINT ["/opt/condense/guard"]
