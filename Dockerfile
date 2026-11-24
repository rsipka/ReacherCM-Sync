FROM docker.io/library/golang:1.27-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /out/reachersync ./cmd/reachersync

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/reachersync /reachersync
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/reachersync"]
CMD ["serve"]
