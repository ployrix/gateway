# Load generator and fixed-response backend used by scripts/bench.sh.
FROM scratch
ARG TARGETARCH
COPY dist/${TARGETARCH}/loadgen /loadgen
COPY dist/${TARGETARCH}/bench-backend /bench-backend
COPY dist/${TARGETARCH}/h1-ceiling /h1-ceiling
USER 65532:65532
