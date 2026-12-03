# Both images are pinned by digest: a tag like "golang:1.27.3" can be re-pushed with other
# content, a digest can't. Dependabot proposes new digests (.github/dependabot.yml), and the
# release workflow checks the distroless digest's signature before building.

FROM golang:1.27.3-bookworm@sha256:dc0963f32053e4bc451d24d87e3892d42d01021b61f093e98eb95c0352bb84b0 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY app/ app/
ARG VERSION=dev
# Static binary (no libc needed), no local paths baked in, version stamped in.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/hello ./app

# distroless/static: no shell, no package manager, nothing to exploit but our binary.
# The :nonroot variant runs as UID 65532.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/hello /hello
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/hello"]
