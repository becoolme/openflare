# Static io_uring probe for the runtime comparison harness. The harness builds
# this image locally and removes it after the run unless --keep-probe-image is
# passed. gcc is pinned by index digest; the final image is scratch, so the
# benchmark container carries only the probe binary.

FROM gcc:13@sha256:923dc680fad02d5dd652b722bd0db26a616aa017d6674389bcaa6141c2e0e872 AS build

COPY probe.c /src/probe.c
RUN cc -O2 -static -Wall -Wextra -o /probe /src/probe.c

FROM scratch
COPY --from=build /probe /probe
ENTRYPOINT ["/probe"]
