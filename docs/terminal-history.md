# Terminal history relay

The device API exposes `GET` and `POST` at `/api/v1/vaults/{id}/terminal-history`. A device bearer token grants access only to the personal vault under its enrolled account. See the [OpenAPI contract](openapi.yaml) for the request shapes.

The relay stores ciphertext and the opaque IDs needed to route records and group them by run. It can see the grouping, order, size, and deletion status of records. The client must authenticate those routing fields with the encrypted record before merging it. A run deletion removes its children's live ciphertext and retains a deletion marker to stop older clients from uploading the children again.

Read pages using the last cursor committed locally. Commit a page and its returned cursor together. When caught up, send the cursor with each write batch. If another device writes first, the upload returns a conflict. Fetch and merge from the last locally committed cursor before retrying. The cursor in a conflict response describes the server head. A server backup restored to an earlier revision can also make a client's read cursor invalid. Clients need a fresh read from zero in that case.

A batch can contain up to 64 records, each with up to 32 KiB of ciphertext. Storage per account is capped at 256 MiB, including a fixed allowance for each record. Account and vault deletion cascade to the history stream. PostgreSQL backups include the encrypted records.
