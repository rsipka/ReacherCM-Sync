# Terminal history relay

The relay is separate from personal and shared vault snapshots. A vault snapshot restore publishes a vault bundle revision and leaves the terminal history stream at its current state. A PostgreSQL restore can rewind that stream. See [server and client compatibility](compatibility.md) and [recovery options](data-and-recovery.md#choose-the-recovery-procedure).

The device API exposes `GET` and `POST` at `/api/v1/vaults/{id}/terminal-history`. A device bearer token grants access only to the personal vault under its enrolled account. See the [OpenAPI contract](openapi.yaml) for the request shapes.

The relay stores ciphertext and the opaque IDs needed to route records and group them by run. It can see the grouping, order, size, and deletion status of records. The client must authenticate those routing fields with the encrypted record before merging it. A run deletion removes its children's live ciphertext and retains a deletion marker to stop older clients from uploading the children again.

Read pages using the last cursor committed locally. A cursor contains a revision number and a random anchor. Send the revision as `after` and the anchor as `anchor` on reads. Start at revision zero with an empty anchor. Commit a page and its returned cursor together. Send that whole cursor with each write batch.

When a write returns a conflict, fetch and merge from the cursor already committed locally. A read conflict means the server can no longer verify the cursor, for example after a database restore or removal of the record at that revision. Reset the download cursor to zero and replay. The cursor in a conflict response describes the server head and must not be saved in place of reading the missed records.

A batch can contain up to 64 records, each with up to 32 KiB of ciphertext. Storage per account is capped at 256 MiB, including a fixed allowance for each record. Account and vault deletion cascade to the history stream. PostgreSQL backups include the encrypted records.
