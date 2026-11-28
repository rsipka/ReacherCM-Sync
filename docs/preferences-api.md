# Portable preferences API

Approved devices can read and update their account's preferences with a bearer access token.
The portal's session also grants access to the same account data. A portal PATCH requires its
usual `X-CSRF-Token` header. Account and device ownership come from the authorized session.

`GET /api/v1/preferences` returns a snapshot. An account starts at revision 0 with empty values.

```json
{"revision":1,"values":{"theme":"light","fontSize":"18"},"supported":["theme","fontSize"]}
```

The `supported` array advertises every key this server accepts. The example is
abbreviated. When the array is absent, the server supports the original keys
`theme`, `locale`, and `terminalCursorStyle`.

Send only fields the user changed in `PATCH /api/v1/preferences`.

```json
{"revision":1,"changes":{"locale":"cs","fontSize":"20","compactLayout":"true","theme":null}}
```

Enum and text values are sent as plain strings. Booleans, numbers, arrays,
objects, and null values inside preferences use JSON encoded into strings so
older clients can still read the whole snapshot. For example, `"mobileBarKeys":"null"`
selects the default keys. A bare JSON `null` in a patch removes the field's
account override. Unknown keys, device-only keys, and invalid values return `400`.
See the [catalog](../internal/portal/preference-catalog.json) for supported types
and limits. Keep that file in sync with the client catalog when changing it.

A successful PATCH returns the resulting snapshot. A stale revision returns `409` and the
current snapshot in the same format. Clients retry their outstanding field changes with the
current revision, so edits to different fields survive. The last accepted write to a field
wins. A PATCH that leaves the snapshot identical keeps the current revision. Revoked devices
receive `401` when they try to read or write preferences.

## Portal and device reports

The portal’s **Preferences** page shows the full application preference catalog.
Use the device picker to see a device’s last reported sync choices and shared
local values alongside the account values. The editor uses the same revisioned
account snapshot as the device API. The page can
retry a concurrent write to a different field and asks the user to review
when the field they are changing has changed.

An enrolled device can send `PUT /api/v1/device/preferences` with its bearer
access token. The token identifies the sender. A successful report returns
`204 No Content` and replaces that device's previous report.

```json
{
  "syncEnabled": true,
  "shareLocalValues": true,
  "modes": {"theme": "sync", "fontSize": "keep_local", "toastPosition": "device_only"},
  "localValues": {"fontSize": "18", "toastPosition": "top-left"}
}
```

The example is abbreviated. Updated devices report a mode for every catalog
entry. The other mode is `unavailable`. Only catalog entries with
`reportValue: true` can carry a local value. Values for settings that are
actively syncing are omitted. Device-only fields eligible for reporting
have a `deviceValueKind` for validation. Local values are off by default.
On opt-out, the device sends a replacement report with no local values.
The Preferences page shows the selected device's last-reported time. Reports from older apps
may be absent. Only the owner account can view a device's report in the portal.
