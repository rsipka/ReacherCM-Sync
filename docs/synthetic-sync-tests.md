# Synthetic desktop sync tests

The Go suite uses a disposable PostgreSQL database. It creates a separate schema for each database test. Set `REACHERSYNC_TEST_DATABASE_URL` to a test-only database and run the server tests from the Go repository.

```sh
go test -race -count=1 ./...
```

The test suite checks organization invitations, owner and admin permissions, grant isolation, audit visibility, viewer and editor access, stale writes, revocation, ownership transfer, key rotation, the portal vault inventory, and device receipt states and privacy.

## Three native clients and the Go server

Build the desktop library test executable from the matching Reacher CM app source checkout and find its path. This is a desktop test build. It needs no installed app, handset, or production account.

```sh
cargo test --manifest-path src-tauri/Cargo.toml --lib --no-run --message-format=json |
  jq -r 'select(.reason == "compiler-artifact" and .profile.test and .executable != null) | .executable'
```

In the server checkout, set `REACHER_NATIVE_SYNC_TEST_BIN` to the absolute path printed above, in addition to the test database URL, and run:

```sh
go test -race -count=1 -run TestThreeNativeClients -v ./internal/portal
```

The Go test starts the real HTTP portal on loopback and creates three synthetic accounts with enrolled devices. It passes their temporary credentials to the native test executable on standard input. Each client uses its own temporary vault directory. They edit the same session from the same starting revision, sync an independent addition and deletion, and compare their final records. The owner then revokes one client and rotates the key. The test verifies that the old key cannot open the new bundle, the revoked account loses visibility, the remaining editor's pending offline change syncs after rotation, and the server receives the final applied-revision receipt from both remaining clients.
