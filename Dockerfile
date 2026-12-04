FROM docker.io/library/golang:1.27-trixie@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee AS build
WORKDIR /src
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY LICENSE ./
COPY scripts/release-notices.sh ./scripts/
ARG BUILD_VERSION
ARG BUILD_COMMIT
ARG BUILD_SOURCE_URL=https://github.com/rsipka/ReacherCM-Sync
RUN CGO_ENABLED=0 go build -buildvcs=false -trimpath \
    -ldflags="-X github.com/rsipka/ReacherCM-Sync/internal/buildinfo.version=${BUILD_VERSION} -X github.com/rsipka/ReacherCM-Sync/internal/buildinfo.commit=${BUILD_COMMIT} -X github.com/rsipka/ReacherCM-Sync/internal/buildinfo.source=${BUILD_SOURCE_URL}" \
    -o /out/reachersync ./cmd/reachersync
RUN CGO_ENABLED=0 bash scripts/release-notices.sh /out/licenses

RUN install -d -m 0700 -o 65532 -g 65532 /out/settings && touch /out/settings/.keep

FROM docker.io/library/postgres:19-trixie@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e AS postgres-next

FROM docker.io/library/postgres:18-trixie@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328 AS backup
COPY --from=build /out/reachersync /reachersync
COPY --from=build /out/licenses /licenses
# pg_dump and pg_restore of the next PostgreSQL major let the worker keep
# backing up a database upgraded to it; it uses the tools matching the server.
# Both images ship the same newest libpq.
COPY --from=postgres-next /usr/lib/postgresql/19/bin/pg_dump /usr/lib/postgresql/19/bin/pg_restore /usr/lib/postgresql/19/bin/
RUN /usr/lib/postgresql/19/bin/pg_dump --version && /usr/lib/postgresql/19/bin/pg_restore --version
# The app joins the postgres group for read-only access to published archives.
RUN test "$(id -u postgres):$(id -g postgres)" = "999:999" \
    && install -d -m 0750 -o postgres -g postgres /backups \
    && touch /backups/.keep
USER postgres
ENTRYPOINT ["/reachersync"]
CMD ["backup-worker"]

FROM build AS archive-build
ARG SOURCE_DATE_EPOCH
COPY . /source
RUN umask 022 \
    && mkdir /release \
    && cp /src/LICENSE /out/ \
    && printf '%s\n' "Corresponding source: ${BUILD_SOURCE_URL}/releases/download/${BUILD_VERSION}/reachersync-source.tar.gz" > /out/SOURCE.txt \
    && bash /source/scripts/release-tar.sh /release/reachersync-linux-amd64.tar.gz /out reachersync LICENSE SOURCE.txt licenses \
    && bash /source/scripts/release-source.sh /release/reachersync-source.tar.gz /source \
    && cd /release \
    && sha256sum reachersync-linux-amd64.tar.gz reachersync-source.tar.gz > SHA256SUMS

FROM scratch AS archives
COPY --from=archive-build /release/ /

FROM scratch AS app
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /usr/share/doc/ca-certificates/copyright /licenses/base/ca-certificates.txt
COPY --from=build /out/licenses /licenses
COPY --from=build /out/reachersync /reachersync
COPY --from=build --chown=65532:65532 /out/settings /settings
COPY --from=backup --chown=999:999 /backups /backups
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/reachersync"]
CMD ["serve"]
