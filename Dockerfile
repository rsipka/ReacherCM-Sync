FROM docker.io/library/golang:1.27-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG BUILD_VERSION
ARG BUILD_COMMIT
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags="-X github.com/rsipka/ReacherCM-Sync/internal/buildinfo.version=${BUILD_VERSION} -X github.com/rsipka/ReacherCM-Sync/internal/buildinfo.commit=${BUILD_COMMIT}" \
    -o /out/reachersync ./cmd/reachersync

RUN install -d -m 0700 -o 65532 -g 65532 /out/settings && touch /out/settings/.keep

FROM docker.io/library/postgres:18-trixie AS backup
COPY --from=build /out/reachersync /reachersync
# The app joins the postgres group for read-only access to published archives.
RUN test "$(id -u postgres):$(id -g postgres)" = "999:999" \
    && install -d -m 0750 -o postgres -g postgres /backups \
    && touch /backups/.keep
USER postgres
ENTRYPOINT ["/reachersync"]
CMD ["backup-worker"]

FROM scratch AS app
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/reachersync /reachersync
COPY --from=build --chown=65532:65532 /out/settings /settings
COPY --from=backup --chown=999:999 /backups /backups
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/reachersync"]
CMD ["serve"]
