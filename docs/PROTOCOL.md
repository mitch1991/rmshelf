# rmshelf wire protocol

The exact device-facing protocol that rmshelf must implement. Source of truth:
`imkarthikk/the legacy server` (fork of `ddvk/the legacy server`, master `f18e29f`), files
`internal/app/{routes,handlers,middleware,claims,codeconnector,app}.go`,
`internal/app/hub/hub.go`, `internal/messages/messages.go`, `internal/common/common.go`,
`internal/storage/fs/{app,blobstore,localblobstorage,documentcreator}.go`,
`internal/storage/models/*.go`.

The web UI API (`/ui/api/*`) is in [UI_API.md](UI_API.md). This file covers only the
server-side effects of UI calls (section 12).

Conventions:

- **MUST**: a stock tablet (xochitl 3.x) or the desktop/mobile app breaks without it.
- **STUB**: return the response shown. The feature is not implemented.
- **OPEN:** an ambiguity or a known the legacy server bug. rmshelf must decide.
- Go `nil` slices encode as JSON `null`. Where this spec shows `null`, the legacy server sends
  `null`. Sending `[]` is acceptable unless marked otherwise.
- "Error JSON" = `{"error":"<message>"}`.

---

## 1. Hosts and TLS

| Item | Value |
|---|---|
| `STORAGE_URL` | Public base URL, for example `https://cloud.example.com`. Default `https://local.appspot.com`. |
| `CloudHost` | Host part of `STORAGE_URL` (no scheme). Default `local.appspot.com`. |
| Constraint | Firmware >= 3.15 accepts only `https` on port 443. Do not put a port in `STORAGE_URL`. |

The tablet reaches the server through a local proxy (the tablet proxy) that maps all
reMarkable hostnames to `STORAGE_URL`. Thus all routes live on one host.

---

## 2. Auth

### 2.1 Header

`Authorization: <scheme> <jwt>`. The server splits on a single space and takes field 2.
It does not check the scheme word. Clients send `Bearer`.

| Failure (device API middleware) | Response |
|---|---|
| No header, bad format, bad signature, no user id, `version != 10` | `401`, `text/plain` body `Unauthorized` |

### 2.2 JWT signing

| Item | Value |
|---|---|
| Algorithm | `HS256` only. Reject all other `alg` values. |
| Key | `JWT_SECRET_KEY` (raw bytes). Must be stable across restarts, or all pairings die. |
| Header | `{"alg":"HS256","kid":"1","typ":"JWT"}` (`kid` is always `"1"`) |
| Validation | Signature, `exp`/`nbf`/`iat` when present (golang-jwt v4 default). |

### 2.3 Token kinds

| Kind | Issued by | `aud` | Expiry | Used on |
|---|---|---|---|---|
| Device token | `POST /token/json/2/device/new` | `"api"` (string) | none (no `exp`) | `/token/json/2/user/new`, `/token/json/{2,3}/device/delete` |
| User token | `POST /token/json/2/user/new` | none | 3 h | all authenticated device routes (section 4+) |
| Web token | `POST /ui/api/login` | `["web"]` | 24 h | `/ui/api/*` (see UI_API.md) |
| Storage token | legacy 1.0 `GetStorageURL` | `["storage"]` | 5 min | `/storage/:token` (STUB, section 11) |

the legacy server does not check `aud` on device or user tokens. It tells them apart by claim
shape: a device token has `auth0-userid`, a user token has `auth0-profile.UserID` and
`version`.

### 2.4 Device token claims

```json
{
  "auth0-userid": "karthik@example.com",
  "device-desc": "remarkable",
  "device-id": "RM110-123-45678",
  "aud": "api"
}
```

`scopes` is omitted (empty). No `exp`, `iat`, `sub`.

### 2.5 User token claims

```json
{
  "auth0-profile": {
    "UserID": "karthik@example.com",
    "IsSocial": false,
    "Connection": "Username-Password-Authentication",
    "Name": "karthik@example.com",
    "NickName": "",
    "GivenName": "",
    "FamilyName": "",
    "Email": "karthik@example.com (via https://cloud.example.com)",
    "EmailVerified": true,
    "CreatedAt": "2026-12-01T10:00:00.000000000Z",
    "UpdatedAt": "2026-12-01T10:00:00.000000000Z"
  },
  "device-desc": "remarkable",
  "device-id": "RM110-123-45678",
  "scopes": "intgr docedit sync:tortoise",
  "version": 10,
  "level": "connect",
  "tectonic": "eu",
  "exp": 1764770400,
  "jti": "ck0tq83ML0U=",
  "iat": 1764759600,
  "iss": "rM WebApp",
  "nbf": 1764759600,
  "sub": "karthik@example.com"
}
```

| Claim | Rule |
|---|---|
| `auth0-profile.UserID`, `sub` | The device token `auth0-userid`, copied as is. |
| `Name` | user email. `NickName` = user nickname. `GivenName` = user name. |
| `Email` | `"<email> (via <STORAGE_URL>)"` |
| `CreatedAt`/`UpdatedAt` | RFC 3339 with nanoseconds (Go `time.Time`). |
| `ClientID`, `Picture` | omitted (omitempty). |
| `version` | always `10`. Reject a token with any other value (token invalidation switch). |
| `jti` | base64 std of bytes `"rM-"` + 3 random bytes + `"/E"` (8 bytes, 12 chars). |
| `exp` | `iat + 3 h`. |
| `scopes` | space-separated, in this order: `intgr docedit`, or `intgr screenshare docedit` with `SCREENSHARE=true` (see 10.2), then `hwcmail:-1 hwc` (only when HWR is set), then `mail:-1` (only when SMTP is set), then `sync:tortoise` (user `Sync15=true`, the default for new users) or `sync:default`, then the user's additional scopes. |

User id handling on each request: strip the prefix `auth0|`, then take the last path
element (`filepath.Base` + `Clean`). Use the result as the storage key.

Sync version per request: `sync:tortoise` or `sync:fox` in `scopes` = sync 1.5. Else sync
1.0. **rmshelf decision:** always issue `sync:tortoise`. Stub sync 1.0 (section 11).

---

## 3. Pairing

### 3.1 Code (issued to a logged-in web user by `GET /ui/api/newcode`)

| Rule | Value |
|---|---|
| Format | 8 chars, each from `a-z`, crypto-random (uniform). Regex `^[a-z]{8}$`. |
| TTL | 5 min, then the code is deleted. |
| Per user | One active code. A new code deletes the previous code of that user. |
| Use | Single use. Consume on lookup. |
| Response | `200`, JSON string, for example `"qkzmwtra"`. |

### 3.2 `POST /token/json/2/device/new` (no auth) — MUST

Request:

```json
{"code":"QKZMWTRA","deviceDesc":"remarkable","deviceID":"RM110-123-45678"}
```

| Step | Rule |
|---|---|
| 1 | Body is not JSON → `400` Error JSON. |
| 2 | Lowercase `code`. Consume it. Unknown or expired → `400`, empty body. |
| 3 | Sign a device token (2.4) with the code's user id. |
| 4 | `200`, `text/plain; charset=utf-8`, body = the JWT (no quotes, no newline). |

Store `deviceDesc` and `deviceID` as given. They go into the device token.

### 3.3 `POST /token/json/2/user/new` (device token) — MUST

No body. `Authorization: Bearer <device token>`.

| Case | Response |
|---|---|
| Bad device token, or user no longer exists | `401`, empty body |
| OK | `200`, `text/plain`, body = user token JWT (2.5) |

The device calls this at boot and when the user token expires.

### 3.4 `POST /token/json/2/device/delete`, `POST /token/json/3/device/delete` — MUST

Device token. Bad token → `401`. OK → `204`, empty. the legacy server keeps no device list, so
this does nothing. **OPEN:** rmshelf may keep a device table and remove the row here.

---

## 4. Discovery (no auth) — MUST

| Method, path | Response `200` |
|---|---|
| `GET /discovery/v1/endpoints` | `{"notifications":"<CloudHost>","webapp":"<CloudHost>"}` (the legacy server adds `"mqttbroker":"<CloudHost>"` only when its MQTT broker runs. rmshelf omits it.) |
| `GET /discovery/v1/webapp` | `{"Host":"<CloudHost>","Status":"OK"}` |
| `GET /service/json/1/:service` | `{"Host":"local.appspot.com","Status":"OK"}`. For `:service == "blob-storage"`: `{"Host":"https://local.appspot.com","Status":"OK"}` |
| `GET /health` | `200` `text/plain` (any text) |

`/service/json/1/*` always returns the literal default host, not `CloudHost`. Old firmware
(< 3) uses it. The proxy resolves it. Keep the literal.

Values have no scheme (except blob-storage) and no trailing slash.

---

## 5. Notifications websocket — MUST

`GET /notifications/ws/json/1`, user token, websocket upgrade. Accept any `Origin`.

| Rule | Value |
|---|---|
| Frames | Server sends text frames, one JSON object each. Server reads and ignores client frames. |
| Fan-out | To all sockets of the same user, except sockets whose device id equals the source device id. A direct screen share message (5.3) goes to the target device's sockets only. |
| Write deadline | 10 s per message. On write error, close the socket. |
| Queue | Per socket buffer 64. When full, drop the message. |

### 5.1 `SyncComplete` (sync 1.5) — the only event a 1.5 device needs

Sent after `PUT /sync/v3/root` with `broadcast:true`, after `POST /sync/v2/sync-complete`,
after `POST /api/v1/sync-complete`, after `POST /doc/v{1,2}/files`, and after web UI changes.

```json
{"message":{"attributes":{"auth0UserID":"karthik@example.com","event":"SyncComplete","sourceDeviceDesc":"","sourceDeviceID":"RM110-123-45678"},"messageid":"1764759600123456789"}}
```

| Field | Rule |
|---|---|
| `messageid` | decimal string of current Unix time in nanoseconds. Also returned as `id` by sync-complete. |
| `auth0UserID` | sanitized user id (section 2.5) |
| `sourceDeviceID` | device id of the caller. For web UI changes: a random UUID (so all devices get it). |
| `sourceDeviceDesc` | always present, `""` |
| Absent keys | `subscription`, `data`, `messageId`, `message_id`, `publishTime`, `publish_time` |

### 5.2 `DocAdded` / `DocDeleted` (sync 1.0 only) — STUB (not sent by rmshelf)

```json
{"message":{"attributes":{"auth0UserID":"u","event":"DocAdded","id":"<docid>","parent":"","sourceDeviceDesc":"some-client","sourceDeviceID":"<dev>","type":"DocumentType","version":"1","vissibleName":"Name"},"messageId":"<uuid>","message_id":"<uuid>","messageid":"<uuid>","publishTime":"<RFC3339Nano>","publish_time":"<RFC3339Nano>"},"subscription":"dummy-subscription"}
```


### 5.3 `ScreenshareMessage` / `ScreenshareRoomCreated` (screen share, 10.2)

```json
{"message":{"attributes":{"auth0UserID":"u","event":"ScreenshareMessage","sourceDeviceDesc":"","sourceDeviceID":"RM110-123-45678"},"data":"<base64 JSON>","messageId":"<uuid>","message_id":"<uuid>","messageid":"<uuid>","publishTime":"<RFC3339Nano>","publish_time":"<RFC3339Nano>"}}
```

| Event | `data` (standard base64 of JSON) |
|---|---|
| `ScreenshareRoomCreated` | `{"roomId":<uuid>}`, to the user's other devices after a room is created or restored by keepalive |
| `ScreenshareMessage` | the signaling payload plus `"sourceDeviceID"` (only object payloads are relayed). After a broadcast: to the user's other devices, with a `{"payload":…}` envelope unwrapped. After a direct message: to `targetClientId`'s sockets only |

---

## 6. CRC32C and `x-goog-hash`

| Rule | Value |
|---|---|
| Algorithm | CRC-32C (Castagnoli, reflected poly `0x82F63B78`, init/xorout `0xFFFFFFFF`). Check value for `123456789` = `0xE3069283`. |
| Encoding | 4 bytes **big-endian**, then base64 std (padding). |
| Header | `x-goog-hash: crc32c=<base64>` |
| Example | body `3\n` → `x-goog-hash: crc32c=7irl8A==` |

Where the server sends it:

| Response | Hash over |
|---|---|
| `GET /sync/v3/files/:hash` | blob bytes |
| `GET /blobstorage?...` | blob bytes |
| `GET /sync/v4/root` | the exact JSON response body bytes |

Request `x-goog-hash` on uploads: the legacy server reads it and ignores it. **OPEN:** rmshelf
SHOULD verify it when present and reply `400` on mismatch. No firmware evidence that a
reject is handled well. Safe default: log only.

---

## 7. Sync 1.5 data model

### 7.1 Blobs

- Content-addressed per user. Blob name = 64-char lowercase hex.
- For file blobs (`.metadata`, `.content`, `.pdf`, `.rm`, ...): name = `sha256(bytes)`.
- For index blobs (document index, root index): name = the index hash (7.4).
- The server stores device blobs under the name the device gives. It does not verify the
  hash. Blobs are immutable. A rewrite with the same name may overwrite.
- Path sanitizing: remove all `.`, `/`, `\` from the name before use.
- The name `root` is reserved (7.5).

### 7.2 Index file format

Text, `\n` line ends, final line ends with `\n`. Fields split on `:`. Empty fields are
dropped on parse (Go `FieldsFunc`).

Line 1: schema version, `3` or `4`.

Schema `4` only, line 2 (summary): `0:.:<entryCount>:<totalSize>`. Parse requires 4 fields
and that the real entry count equals `<entryCount>`.

Entry lines (5 fields): `<hash>:<type>:<name>:<subfiles>:<size>`

| Field | File entry (inside a doc index) | Doc entry (inside root index) |
|---|---|---|
| `hash` | sha256 hex of the file | the doc index hash |
| `type` | `0` | `80000000` |
| `name` | `<docid>.<ext>` or `<docid>/<page>.rm` etc. | `<docid>` (UUID) |
| `subfiles` | `0` | number of file entries in the doc index |
| `size` | file byte size | sum of the file sizes of the doc |

Empty lines: skip. Unknown line-1 schema: parse error.

Example root index, schema 3, one PDF:

```
3
9f2c...e1:80000000:0b6d6c2a-6a4e-4d9f-9b4a-2f3c5d6e7f80:3:84213
```

Same, schema 4:

```
4
0:.:1:84213
9f2c...e1:80000000:0b6d6c2a-6a4e-4d9f-9b4a-2f3c5d6e7f80:3:84213
```

Its doc index (the legacy server always writes doc indexes with schema `3`):

```
3
a1...:0:0b6d6c2a-6a4e-4d9f-9b4a-2f3c5d6e7f80.content:0:612
b2...:0:0b6d6c2a-6a4e-4d9f-9b4a-2f3c5d6e7f80.metadata:0:263
c3...:0:0b6d6c2a-6a4e-4d9f-9b4a-2f3c5d6e7f80.pdf:0:83338
```

### 7.3 Order

Sort entries by `name`, byte-wise ascending, both in doc indexes and in the root index.
(the legacy server sorts doc entries. It sorts root entries only after it re-reads the tree.
Sorting always is safe and makes hashes stable.)

### 7.4 Index hash (server-authored indexes)

`hash = hex(sha256(raw32(e1.hash) || raw32(e2.hash) || ...))`, entries sorted by `name`,
`raw32` = the 32 bytes decoded from the hex hash. The summary line and the schema line are
not part of the hash. An empty index hashes to
`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (sha256 of nothing).

**OPEN:** the legacy server uses this rule for schema 3 and schema 4. The reMarkable cloud with
schema 4 may name index blobs by `sha256(index file bytes)` instead. the legacy server with the
default `HASH_SCHEMA_VERSION=3` is the tested path (348/348 docs synced on 2026-12-02).
Default rmshelf to schema 3. Device-authored indexes are stored verbatim either way.

### 7.5 Root pointer and generation

Per user, the server keeps:

- `root` = the current root index hash (64 hex string, no newline).
- `generation` = int64. `0` when no root exists. `+1` on each accepted root write.

(the legacy server derives generation from the size of an append-only `.root.history` file:
`size / 86`, one line `<RFC3339 UTC> <hash>\n` per write. rmshelf uses a counter and may
keep a history table.)

CAS rule for a root write with expected generation `g`:

```
if root_exists && current_gen > 0 && current_gen != g  -> reject (412)
else write root = hash, generation = current_gen + 1, return the new generation
```

Hold a per-user lock across read-compare-write. A write when no root exists always succeeds
(any `g`).

### 7.6 New account (PR #512, present in this fork)

On `GET /sync/v4/root` when no root exists: create an empty root, then answer normally.

1. Write blob `e3b0c442...b855` with content `3\n` (schema 3) or `4\n0:.:0:0\n` (schema 4).
2. Root write with `g = 0` → generation `1`. If a concurrent write won, keep it.
3. Answer from the stored state.

`GET /sync/v3/root` does **not** do this. It answers `404`.

---

## 8. Sync 1.5 endpoints (user token) — MUST

### 8.1 `GET /sync/v4/root`

Response `200`, `Content-Type: application/json`, header `x-goog-hash: crc32c=<crc of body>`:

```json
{"generation":1,"hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","schemaVersion":3}
```

`x-goog-hash: crc32c=+9fU5Q==` for exactly these bytes. Key order and no whitespace
matter, because the CRC covers the bytes. Compute the CRC over the bytes you send.

`schemaVersion` is the constant `3` in the legacy server, even when `HASH_SCHEMA_VERSION=4`.
**OPEN:** send the configured schema version instead? Keep `3` with schema 3.

Errors: `500` empty.

### 8.2 `GET /sync/v3/root`

| Case | Response |
|---|---|
| Root exists | `200` `{"generation":5,"hash":"<64hex>"}` (no `x-goog-hash`) |
| No root | `404` `{"message":"root not found"}` |

### 8.3 `PUT /sync/v3/root`

Request: `{"generation":5,"hash":"<64hex>","broadcast":true}`

| Case | Response |
|---|---|
| Body not JSON | `400` empty |
| CAS fail (7.5) | `412` empty |
| OK | `200` `{"generation":6,"hash":"<64hex>"}` (echoes the request hash) |
| Storage error | `500` empty |

On OK with `broadcast:true`: send `SyncComplete` (5.1) from the caller's device id.
the legacy server does not check that blob `hash` exists. **OPEN:** rmshelf MAY reject a root
whose blob is missing (`400`). Not tested with firmware.

`hash` is `omitempty` in Go. An empty request hash gives a response without `hash`.

### 8.4 `GET /sync/v3/files/:hash`

| Case | Response |
|---|---|
| Found | `200`, `application/octet-stream`, `Content-Length`, `x-goog-hash: crc32c=...`, body = blob |
| Not found | `404` empty |

### 8.5 `PUT /sync/v3/files/:hash`

Headers from device: `rm-filename: <docid>.<ext>` (or `roothash` style names), `x-goog-hash`,
`Content-Type: application/octet-stream`. Body = blob bytes. Both headers are informational.

Response `200` empty. Storage error `500`.

**OPEN:** in the legacy server, `PUT /sync/v3/files/root` writes the root pointer with CAS `g=0`.
Firmware does not do this. rmshelf: reject name `root` here with `400`.

### 8.6 `POST /sync/v3/check-files`

Request: `{"filename":"<name>","files":["<hash>", ...],"reason":"<text>"}`

Response `200` `{"missingFiles":[...]}`: the hashes in `files` that the server does not have.

the legacy server bug: it always answers `{"missingFiles":null}` (it never checks). Answer the
real list. Bad JSON → `400` Error JSON.

### 8.7 `GET /sync/v3/missing`

Response `200` `{"hashes":null}`. STUB.

### 8.8 `POST /sync/v2/sync-complete`

Request: `{"generation":6}`. Bad JSON → `400` Error JSON.
Response `200` `{"id":"<messageid>","generation":0}`. Sends `SyncComplete` (5.1).
`generation` in the response is always `0`.

### 8.9 `POST /sync/reports/v1`

Body: any (the device sends a JSON error report). The server ignores it.
Response `200` empty. **OPEN:** no schema is known from the code. Log the body.

### 8.10 Signed-URL flow (older 1.5 clients) — MUST

| Method, path | Purpose |
|---|---|
| `POST /api/v1/signed-urls/downloads`, `POST /sync/v2/signed-urls/downloads` | get a GET URL |
| `POST /api/v1/signed-urls/uploads`, `POST /sync/v2/signed-urls/uploads` | get a PUT URL |
| `POST /api/v1/sync-complete` | no body. `200` `{"id":"<messageid>","generation":0}`. Sends `SyncComplete`. |

Request: `{"http_method":"GET","initial_sync":false,"relative_path":"<hash or root>"}`.
Empty `relative_path` → `400` `{"error":"no rel"}`. Bad JSON → `400` Error JSON.

Response `200`:

```json
{"expires":"2026-12-03T10:05:00.123456789Z","method":"PUT","relative_path":"<path>","url":"https://cloud.example.com/blobstorage?blobid=<path>&exp=1764756300&scope=write&signature=<hex>&uid=<uid>","maxuploadsize_bytes":7000000000}
```

| Field | Rule |
|---|---|
| `method` | `GET` for downloads, `PUT` for uploads |
| `expires` | now + 5 min, UTC, RFC 3339 with nanoseconds |
| `maxuploadsize_bytes` | `7000000000` on uploads. Omitted on downloads. |
| `url` | `STORAGE_URL + "/blobstorage?" + query`. Query keys sorted alphabetically (Go `url.Values.Encode`): `blobid`, `exp`, `scope`, `signature`, `uid`. |
| `exp` | Unix seconds (decimal) |
| `scope` | `read` (download) or `write` (upload) |
| `signature` | `hex(HMAC-SHA256(JWT_SECRET_KEY, uid ‖ blobid ‖ exp ‖ scope))`, plain concatenation, no separator. Any empty part → signing error → `500`. |

`GET /blobstorage?...` (no auth header):

| Case | Response |
|---|---|
| Bad signature, expired, scope != `read` | `403` empty |
| `blobid` empty | `400` |
| Not found | `404` |
| OK | `200` octet-stream, `x-goog-hash`. When `blobid == root`: also `x-goog-generation: <gen>`. Body for `root` = the root hash string. |

`PUT /blobstorage?...` (no auth header):

| Case | Response |
|---|---|
| Bad signature, expired | `403` |
| `blobid` empty | `400` |
| scope != `write` | `403` |
| `blobid == root`: request header `x-goog-if-generation-match: <g>` (missing or unparsable = `0`). CAS (7.5) fail | `412` empty |
| OK | `200` `{}`, header `x-goog-generation: <new gen>` (non-root writes: `1`) |

Verify: `exp` >= now, and the signature matches (constant-time compare).

---

## 9. "Read on reMarkable" uploads (user token) — MUST

Both create a new document at the root (parent `""`) and send `SyncComplete` (5.1).

### 9.1 `POST /doc/v1/files` (multipart)

| Part | Rule |
|---|---|
| `meta` (field) | JSON `{"file_name":"Title"}`. Missing/not JSON → `400`. |
| `file` (file) | Part `Content-Type` must be `application/pdf` or `application/epub+zip`. Else `400` `{"error":"unsupported content type"}`. Missing → `400`. |

Doc name = `file_name` (extension from content type, then stripped again). OK → `200` empty.
Failure → `400` `{"error":"can't upload"}` (the legacy server `internalError` uses `400`).

### 9.2 `POST /doc/v2/files` (raw body)

| Header | Rule |
|---|---|
| `rm-meta` | base64 std of `{"file_name":"Title"}`. Missing/empty/bad → `400`. |
| `Content-Type` | `application/pdf` or `application/epub+zip`. Else `400`. |

Body = file bytes. Responses as 9.1. `OPTIONS /doc/v2/files` → `200` (CORS preflight; it is
inside the auth group, so a preflight without a token gets `401` in the legacy server).

---

## 10. Other device endpoints — STUB

| Method, path | Auth | Stub response |
|---|---|---|
| `GET /settings/v1/beta` | none | `200` `{"enrolled":false,"available":true}` |
| `POST /settings/v1/beta` | none | `200` empty |
| `POST /analytics/v2/events` | none | `201` `{"message":"Success"}` |
| `POST /v1/reports`, `/v2/reports`, `/report/v1`, `/v2/events` | none | `200` empty |
| `POST /integrations/v2/messaging/...`, `GET /integrations/v2/calendars/...` | user | `404` (only storage integrations exist, see 10.1) |
| `POST /api/v2/document`, `POST /share/v1/email` | user | `500` empty (SMTP not configured) |
| `POST /api/v1/page`, `POST /convert/v1/handwriting` | user | `400` (HWR not configured; scope `hwc` is not issued) |
| `POST /passcode/v1/resets/:uuid` | user | `201` empty (store `{DeviceID,DeviceName,RequestID,Created,Expires(+24h),Approved:false}`) |
| `GET /passcode/v1/resets/:uuid` | user | `200` that object, or `404` |
| `GET /mqtt` | none | not routed (`404`) |

Passcode reset JSON (if implemented):
`{"DeviceID":"...","DeviceName":"reMarkable","RequestID":"<uuid>","Created":"<RFC3339>","Expires":"<RFC3339>","Approved":false}`.
Web approval sends a ws message with `event:"PasscodeResetApproved"`, `id:<RequestID>`,
`deviceID`, `deviceName`, `version:"1"`, `data: base64("PasscodeResetApproved")`.


### 10.1 Integrations: "Directory in file system" (`localfs`) — MUST

The tablet browses, downloads and uploads files in a server directory. Source:
the legacy server `internal/integrations/{integrations,localfs,webdav}.go`, `internal/app/handlers.go`
(`integrations*`) and `routes.go`. Every route needs a user token (2.5). No token or a bad
token → `401`. Integrations are per user: a tablet sees only the integrations of its token's
`UserID`. Web CRUD: UI_API.md "Integrations".

**Routes.** v1 and v2 are aliases with the same handlers:

| v1 | v2 | Handler |
|---|---|---|
| `GET /integrations/v1/` | `GET /integrations/v2/instances` | list |
| `GET /integrations/v1/:intid/folders/:folderid` | `GET /integrations/v2/storage/:intid/folders/:folderid` | browse |
| `GET /integrations/v1/:intid/files/:fileid` | `GET /integrations/v2/storage/:intid/files/:fileid` | download |
| `GET /integrations/v1/:intid/files/:fileid/metadata` | `GET /integrations/v2/storage/:intid/files/:fileid/metadata` | metadata |
| `POST /integrations/v1/:intid/files/:folderid` | `POST /integrations/v2/storage/:intid/files/:folderid` | upload |

**Ids.** `folderid` `root` = the integration directory. Any other folder or file id =
base64 **URL alphabet with padding** (Go `base64.URLEncoding`) of the path relative to the
integration directory, with a leading `/` (`/Books/a.pdf` → `L0Jvb2tzL2EucGRm`). The
tablet only echoes ids it got from the server.

**List** → `200`:
`{"integrations":[{"added":"<RFC3339 created time; Go sends the zero time>","id":"<uuid>","issues":"","name":"<name>","provider":"localfs","providerType":"localfs","userID":"<UserID>"}]}`.
Go passes `localfs` through `fixProviderName`/`ProviderType` unchanged, so both fields are
`localfs`. No integrations → `{"integrations":[]}` (Go would send `null`).

**Browse** (`folderDepth` query, default `1`; rmshelf clamps it to 1..5) → `200` folder:
`{"folderID","id","name","path":"","files":[...],"subFolders":[...]}`. `id` = `folderID` =
the requested id. `name` is `LocalFS root` for `root`, else the base name. Each sub folder
is the same shape, filled `folderDepth - 1` levels deep. Each file:

`{"dateChanged":"<RFC3339>","fileExtension":"pdf","fileID":"<id>","fileType":"pdf","id":"<id>","name":"<base name without extension>","providedFileType":"application/pdf","supportedFileTypes":["application/pdf"],"size":<bytes>,"sourceFileType":"application/pdf"}`

Only `.pdf` (`application/pdf`) and `.epub` (`application/epub+zip`) files are listed; other
files are skipped. rmshelf also skips symlinks and dot files, and sorts entries by name.

**Download** → `200`, `Content-Type: application/octet-stream`, `Content-Length`, file bytes.

**Metadata** → `200`
`{"id":"<fileid>","name":"<base name with extension>","thumbnail":"","sourceFileType":"<mime>","providedFileType":"<mime>","fileType":"pdf"}`
(`thumbnail` is Go `[]byte{}`, which JSON-encodes as `""`).

**Upload**: query `name` (title, no extension) and `fileType` (extension, for example `pdf`);
body = raw file bytes. Go writes `<folder>/<name>.<fileType>` with `os.Create` → `200`
`{"id":"<file id>"}`.

**Status codes.** the legacy server returns `500` for every failure. rmshelf returns `404` for an
unknown integration, an undecodable id, a missing path or a path outside the integration
directory, `400` for an empty `fileType`, `413` over the upload cap. Every error has a JSON
body `{"error": msg}`.

**rmshelf rules (security; not in Go).** Go joins the decoded id to the configured path
unchecked, so `..` escapes it. rmshelf:
- confines every integration to one root: `INTEGRATIONS_DIR_ROOT` (default `DATADIR/files`,
  created on first use). The integration `path` is relative to that root.
- resolves every id: only plain components (no `..`, no absolute path), then canonicalizes the
  deepest existing part and checks it is still inside the integration directory. A symlink that
  leads out → `404`.
- uploads: the name drops `/ \ :` and control characters, leading dots and spaces, and is cut to
  200 bytes (empty → `Untitled`); `fileType` keeps only ASCII letters and digits (max 10). An
  existing file is **never overwritten**: the server writes `name (2).pdf`, `name (3).pdf`, ...
  and returns that id. The body streams to a temp file in the target folder, then a rename.
  Over `INTEGRATIONS_MAX_UPLOAD_MB` (default 200) → `413`, and nothing is kept.
- Audit event `integration.upload` with the integration name, relative path and size.

**Nextcloud and WebDAV providers.** An integration of provider `nextcloud` or `webdav` (UI_API.md
"Integrations") is served by the same tablet routes, ids and shapes; the tablet cannot tell it from
`localfs`. Bullets say which provider they are about; the rest holds for both.
- `providerType` is `localfs` and `provider` is `localfs` in the list: the tablet only knows that
  type, and this is the compatible choice. Nothing else in the list changes.
- `root`, Nextcloud: lists each mapping's folder (`remotePath`) as a top-level folder; a mapped
  folder that does not exist is left out. The root name is `Nextcloud`.
- `root`, WebDAV: the one configured folder (`path` under `url`) is the root itself, named `WebDAV`;
  there are no mappings.
- Ids are the same base64 URL form of the path. Nextcloud: relative to the Nextcloud files root, and a
  path outside every mapping → `404`. WebDAV: relative to the folder (`url` + `path`), so nothing
  above it is reachable. Paths are checked as whole components: `..`, `.`, `\\`, NUL and a
  second root are refused before any request, `Books/Shelf2` is not inside `Books/Shelf`, and each
  segment is percent-encoded into the WebDAV URL (a `..` is refused there too). Dot files are skipped; only PDF/EPUB are listed. Redirects from
  the server are never followed.
- Download streams the WebDAV body (`Content-Length` is left out when the server sends none).
- Upload: the body is spooled to `DATADIR/tmp` (WebDAV needs the length). Nextcloud: `PUT` with
  `If-None-Match: *`. WebDAV (generic servers may ignore that header): `PUT` to a hidden
  `.rmshelf-upload-<uuid>` file, then `MOVE` with `Overwrite: F`, and the temp file is deleted on
  failure. A `412` (name taken) retries `name (2).pdf`, `name (3).pdf` ... so nothing is
  overwritten. The name search is capped at 99 names (`409` beyond that, or when the folder keeps
  changing), as for `localfs`; the spool file is deleted on every path, error or not. Uploading to
  `root` writes, for Nextcloud, into the first mapping's folder (reordering mappings changes it, the
  direction is not considered), for WebDAV into the folder itself; if that folder is missing →
  `404`, nothing is created. Over
  `INTEGRATIONS_MAX_UPLOAD_MB` → `413`.
- Errors: a missing item → `404`; any other upstream failure (Nextcloud or WebDAV) → `502` with a fixed
  text, so nothing the server said (or the password) reaches the tablet.

### 10.2 Screen share signaling (`/screenshare/v1/rooms*`, user token, OS 3.27+)

The server only keeps the WebRTC signaling; frames go peer to peer. MQTT signaling (older firmware) is
not served. Off by default: the scope `screenshare` is issued, and these routes answered, only with
`SCREENSHARE=true`; otherwise every route below is `404` and the tablet hides the feature. Messages are
also relayed to the user's devices over the notifications websocket (5.3).

| Method, path | Response |
|---|---|
| `POST /screenshare/v1/rooms` | `201` `{"roomId":<uuid>,"createdAt":<RFC3339Nano>,"iceServers":[…]}` |
| `POST /screenshare/v1/rooms/join-active` | `200` `{"roomId","clients","iceServers"}` (the caller's newest room), or `404 {"error":"no active room"}` |
| `GET /screenshare/v1/rooms/:id` | `200` `{"roomId","createdAt","clients"}`, or `404 {"error":"room not found"}` |
| `DELETE /screenshare/v1/rooms/:id` | `204`, also when the room is already gone |
| `POST /screenshare/v1/rooms/:id/keepalive` | `200`. An unknown id minted for the caller is re-created (rooms are lost on restart, the tablet keeps its id); a room the web viewer stopped (for 10 min) or any other unknown id → `404` |
| `POST /screenshare/v1/rooms/:id/messages/broadcast` | Body: any JSON, stored as the payload. Drops the room's older messages (a new negotiation). `200`, `400` not JSON, `404` |
| `POST /screenshare/v1/rooms/:id/messages/direct` | Body `{"payload":…,"targetClientId":"…"}` (target required). Appended. `200`, `400`, `404` |

- `clients`: `[{"clientId":<device id>,"userId","isOwner":true}]`. A stored message is
  `{"type":"broadcast"|"direct","seq","clientId","targetClientId"?,"payload"}`; `seq` only grows, so a
  reader's cursor survives a broadcast. A payload may be wrapped as `{"type":"webtrc","payload":{…}}`.
- A room belongs to the user who created it; another user's room id answers `404` everywhere.
- A room id is bound to its owner (its last 7 bytes are a MAC of the rest and the user id, keyed with
  `JWT_SECRET_KEY`), so keepalive restores a room only for that user, also after a restart; any other
  id → `404`.
- Limits: 4 rooms per user (a fifth drops the oldest), 256 messages and 1 MiB per room (`429`), 64 KiB
  per body (`413`). A room with no keepalive or message for 60 s is dropped (checked every 15 s).
- `iceServers` comes from `ICE_SERVERS` (default `[{"url":"stun:stun.l.google.com:19302"}]`): one
  `{"url":…}` entry per URL (other fields such as `username`/`credential` kept), as the tablet rejects
  `urls` arrays. Entries without a URL are dropped; invalid JSON or no usable entry falls back to the default.

---

## 11. Legacy sync 1.0 — STUB

New users have `Sync15=true`. rmshelf issues only `sync:tortoise`. A device in 1.0 mode is
not supported.

| Method, path | Stub |
|---|---|
| `GET /document-storage/json/2/docs` | `200` `[]` |
| `PUT /document-storage/json/2/upload/request` | `200` `[]` |
| `PUT /document-storage/json/2/upload/update-status` | `200` `[]` |
| `PUT /document-storage/json/2/delete` | `200` `[]` |
| `GET`/`PUT /storage/:token` | `400` |

---

## 12. Server-authored changes (web UI)

All UI writes go through the same tree update:

1. Load the current root index and generation `g`.
2. Apply the change. Write all new blobs first (files, doc index, root index).
3. Root write with CAS `g` (7.5). On `412`, reload and retry. Max 3 tries, then fail.
4. Send `SyncComplete` (5.1) with a random source device id.

the legacy server sends step 4 only after upload. It does not notify after rename/move, folder
create, or delete. rmshelf sends it after every change.

### 12.1 `.metadata` blob (server-authored)

Compact JSON (no whitespace), this key order:

```json
{"visibleName":"Title","type":"DocumentType","parent":"","createdTime":"1764759600123","lastModified":"1764759600123","lastOpened":"","lastOpenedPage":0,"version":1,"pinned":false,"synced":true,"modified":false,"deleted":false,"metadatamodified":true}
```

| Field | Rule |
|---|---|
| `type` | `DocumentType` or `CollectionType` |
| `parent` | `""` = root, `"trash"` = trash, else a folder doc id |
| times | Unix milliseconds as a **string** |

### 12.2 `.content` blob for PDF/EPUB (server-authored)

Exact bytes (starts with `\n`, tab-indented, ends with `}\n`), `<ft>` = `pdf` or `epub`:

```
\n{\n\t"dummyDocument": false,\n\t"extraMetadata": {\n\t\t"LastPen": "Finelinerv2",\n\t\t"LastTool": "Finelinerv2",\n\t\t"ThicknessScale": "",\n\t\t"LastFinelinerv2Size": "1"\n\t},\n\t"fileType": "<ft>",\n\t"fontName": "",\n\t"lastOpenedPage": 0,\n\t"lineHeight": -1,\n\t"margins": 180,\n\t"orientation": "portrait",\n\t"pageCount": 0,\n\t"pages": [],\n\t"textScale": 1,\n\t"transform": {\n\t\t"m11": 1,\n\t\t"m12": 0,\n\t\t"m13": 0,\n\t\t"m21": 0,\n\t\t"m22": 1,\n\t\t"m23": 0,\n\t\t"m31": 0,\n\t\t"m32": 0,\n\t\t"m33": 1\n\t}\n}\n
```

The bytes need not match exactly. Valid JSON with `fileType` is enough for the tablet.

### 12.3 Upload PDF/EPUB (`POST /ui/api/documents/upload`)

Extension check on the file name, case-sensitive: `.pdf`, `.epub`, `.rmdoc`. Else error.

1. `docid` = new UUID v4 (lowercase).
2. Name = file name without extension.
3. Blobs: `<docid>.metadata` (12.1, `version:1`, `parent` from the form), `<docid>.content`
   (12.2), `<docid>.pdf` or `<docid>.epub` (raw upload, streamed, sha256 while writing).
4. Doc index (schema 3, 3 entries, sorted), named by 7.4. Doc size = sum of 3 sizes.
5. Root line `<dochash>:80000000:<docid>:3:<size>`. Update root (step 3 above).

### 12.4 Upload `.rmdoc`

`.rmdoc` = zip. Rules:

1. Find the first entry whose name ends with `.metadata`. None → error.
   `docid` = that name without `.metadata`.
2. If `docid` already exists in the tree → `409` `{"error":"document \"<name>\" already exists (id: <docid>)","docId":"<docid>"}`.
3. Each other zip entry becomes one file entry. Entry `name` = zip path as is (for example
   `<docid>/<pageid>.rm`). Blob = sha256 of the entry bytes. Skip directory entries
   (names ending `/`); the legacy server stores them as empty blobs.
4. Doc index + root line as 12.3.

the legacy server bug: when the UI passes a `parent`, it stores the original `.metadata` bytes,
so the tablet still sees the old parent. rmshelf: rewrite `.metadata` with the new
`parent`, `synced:true`, `metadatamodified:true`, then hash that.

### 12.5 New folder (`POST /ui/api/folders`)

One file only: `<docid>.metadata` with `type:"CollectionType"`. Doc index has 1 entry.
Root line `<dochash>:80000000:<docid>:1:<size>`.

### 12.6 Rename/move (`PUT /ui/api/documents`)

Load the doc, set `visibleName` and `parent`, `version += 1`. Re-serialize the full
metadata JSON (12.1 key order, keep other fields), write blob, replace the `.metadata`
entry hash, rebuild doc index and root.

### 12.7 Delete (`DELETE /ui/api/documents/:id`)

Remove the doc line from the root index (hard delete, not trash). Blobs stay (no GC in
the legacy server). **OPEN:** child docs of a deleted folder keep a dangling `parent`. The UI
shows them at root. The tablet behaviour is not checked. Move to trash
(`parent:"trash"`) may be safer.

### 12.8 Read-side rules (UI tree, export)

- Parse device-authored indexes as 7.2 (schema 3 and 4).
- A doc with `.metadata` `deleted:true` is hidden.
- File type for the UI = `.content` `fileType` (`pdf`, `epub`, `notebook`). Size = sum of
  file sizes, or `.content` `sizeInBytes` when present.
- `GET /ui/api/documents/:id?type=rmdoc`: zip of all file entries, zip path = entry `name`.
  Header `Content-Disposition: attachment; filename="<docid>.rmdoc"`.
- `?type=pdf` (default): the legacy server renders annotations onto the PDF (rmapi exporter).
  **OPEN:** rmshelf MAY return the raw `.pdf` payload until a renderer exists.

---

## 13. Status-code quirks to keep or drop

| the legacy server behaviour | rmshelf |
|---|---|
| `internalError()` replies `400` with Error JSON, not `500` | Keep `400` for `/doc/v{1,2}/files` only. |
| Device middleware `401` body is `text/plain` `Unauthorized` | Keep. |
| `newDevice` bad code → `400` empty | Keep. |
| Blob writes with any name succeed, no hash check | Keep (device authority), see 6 OPEN. |
| `check-files` always `null` | Drop (answer the real list). |
