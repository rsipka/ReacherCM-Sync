# Portable preferences API

Approved devices can read and update their account's preferences with a bearer access token.
The portal's session also grants access to the same account data. A portal PATCH requires its
usual `X-CSRF-Token` header. Account and device ownership come from the authorized session.

`GET /api/v1/preferences` returns a snapshot. An account starts at revision 0 with empty values.

```json
{"revision":1,"values":{"theme":"light","terminalCursorStyle":"bar"}}
```

Send only fields the user changed in `PATCH /api/v1/preferences`.

```json
{"revision":1,"changes":{"locale":"cs","theme":null}}
```

Supported preferences are `theme` (`dark`, `light`, or `system`), `terminalCursorStyle`
(`block`, `underline`, or `bar`), and `locale` (`en`, `cs`, `de`, `es`, `fr`, `el`,
`it`, `bg`, `ru`, or `zh`). Other fields and invalid values return `400`. A value of
`null` removes that field's server override.

A successful PATCH returns the resulting snapshot. A stale revision returns `409` and the
current snapshot in the same format. Clients retry their outstanding field changes with the
current revision, so edits to different fields survive. The last accepted write to a field
wins. A PATCH that leaves the snapshot identical keeps the current revision. Revoked devices
receive `401` when they try to read or write preferences.
