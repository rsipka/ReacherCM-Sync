FROM docker.io/library/golang:1.27-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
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
# The Reacher Link agent ships in the same release. Its build stays a
# separate step and target so it can get its own release line later.
RUN for arch in amd64 arm64; do \
      CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -buildvcs=false -trimpath \
        -ldflags="-X github.com/rsipka/ReacherCM-Sync/internal/buildinfo.version=${BUILD_VERSION} -X github.com/rsipka/ReacherCM-Sync/internal/buildinfo.commit=${BUILD_COMMIT} -X github.com/rsipka/ReacherCM-Sync/internal/buildinfo.source=${BUILD_SOURCE_URL}" \
        -o /out/agent-$arch/reacherlink ./cmd/reacherlink || exit 1; \
    done
RUN CGO_ENABLED=0 bash scripts/release-notices.sh /out/licenses

RUN install -d -m 0700 -o 65532 -g 65532 /out/settings && touch /out/settings/.keep \
    && install -d -m 0700 -o 65532 -g 65532 /out/link-state && touch /out/link-state/.keep \
    && install -d -m 0755 -o 65532 -g 65532 /out/web

FROM docker.io/library/postgres:19-trixie@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e AS postgres-next

FROM docker.io/library/postgres:18-trixie@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579 AS backup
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
    && for arch in amd64 arm64; do \
         cp -R /out/licenses /out/LICENSE /out/SOURCE.txt /out/agent-$arch/ \
         && bash /source/scripts/release-tar.sh /release/reacherlink-linux-$arch.tar.gz /out/agent-$arch reacherlink LICENSE SOURCE.txt licenses || exit 1; \
       done \
    && bash /source/scripts/release-source.sh /release/reachersync-source.tar.gz /source \
    && cd /release \
    && sha256sum reachersync-linux-amd64.tar.gz reacherlink-linux-amd64.tar.gz reacherlink-linux-arm64.tar.gz reachersync-source.tar.gz > SHA256SUMS

FROM scratch AS archives
COPY --from=archive-build /release/ /

FROM scratch AS app
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /usr/share/doc/ca-certificates/copyright /licenses/base/ca-certificates.txt
COPY --from=build /out/licenses /licenses
COPY --from=build /out/reachersync /reachersync
COPY --from=build --chown=65532:65532 /out/settings /settings
# The web service installs the web app's build here (a volume in Compose).
COPY --from=build --chown=65532:65532 /out/web /web
COPY --from=backup --chown=999:999 /backups /backups
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/reachersync"]
CMD ["serve"]

FROM scratch AS link-agent
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /usr/share/doc/ca-certificates/copyright /licenses/base/ca-certificates.txt
COPY --from=build /out/licenses /licenses
COPY --from=build /out/agent-amd64/reacherlink /reacherlink
COPY --from=build --chown=65532:65532 /out/link-state /var/lib/reacherlink
ENV REACHERLINK_STATE_DIR=/var/lib/reacherlink
USER 65532:65532
VOLUME /var/lib/reacherlink
ENTRYPOINT ["/reacherlink"]
CMD ["run"]
