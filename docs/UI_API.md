# Web UI API (`/ui/api/*`)

The exact contract the React app in `ui/` expects. Derived from `ui/src` and the
the legacy server Go reference (`internal/ui/routes.go`, `handlers.go`, `viewmodel/models.go`).

**MUST** = the UI breaks without it. **STUB** = return the minimal valid response shown, so
the page renders an empty state and the console stays clean.

## Serving

- `ui/dist` is built with Vite `base: "/"`. Serve it at `/`: `/assets/*`, `/favicon.ico`,
  `/robots.txt`, `/pdf.worker.js` as static files.
- SPA fallback: any `GET` that is not a static file and does not start with `/api` or
  `/ui/api` returns `index.html` (routes: `/documents/:id`, `/connect`, `/settings/*`,
  `/screenshare`, `/admin`, `/login`; `/profile`, `/integrations` and `/admin/storage` redirect into `/settings`). Non-GET or API misses return 404.
- API base is hard-coded: `ROOT_URL = "/ui/api"` (`ui/src/common/constants.js`). Same origin,
  so no CORS.
- Dev: `pnpm dev` (port 5173) proxies `/ui/api` to `http://localhost:3100`.

## Auth

- `POST /ui/api/login` sets an HttpOnly cookie (`SameSite=Strict`, `Path=/`, 24 h,
  `Secure` when behind HTTPS) and returns the same JWT as the plain-text body.
- The UI sends **no** `Authorization` header. It relies on the cookie. The server should also
  accept `Authorization: Bearer <jwt>` (scripts, installer).
- The UI decodes the JWT body (no verify) and stores it in `localStorage.currentUser`.
  Claims it reads:

  ```json
  {
    "UserID": "karthik@example.com",
    "BrowserID": "uuid-v4",
    "Email": "karthik@example.com",
    "scopes": "sync15",
    "Roles": ["Admin"],
    "exp": 1767225600, "iss": "rmshelf WEB", "aud": ["web"]
  }
  ```

  `Roles[0] === "Admin"` shows the Admin nav. Non-admins get `["User"]`. `scopes` is optional
  (`"sync15"` shows "Sync 1.5" on Profile).
- Any authenticated endpoint returns **401** on a missing/bad token. The UI then clears
  storage and reloads to `/login`.

## Errors (MUST, all endpoints)

Every non-2xx response must carry a `Content-Type` header. `handleError` calls
`r.headers.get("Content-Type").startsWith(...)` and throws a TypeError when the header is
missing. Preferred body: `application/json` with `{"error": "message"}`. A `400` with
`text/plain` is also shown as-is.

## Endpoints

| Method | Path | Auth | Kind |
|---|---|---|---|
| POST | `/login` | no | MUST |
| GET | `/logout` | no | MUST |
| POST | `/register` | localhost only | MUST |
| HEAD | `/` | yes | MUST |
| GET | `/documents` | yes | MUST |
| GET | `/documents/:id` | yes | MUST |
| POST | `/documents/upload` | yes | MUST |
| PUT | `/documents` | yes | MUST |
| DELETE | `/documents/:id` | yes | MUST |
| POST | `/folders` | yes | MUST |
| GET | `/newcode` | yes | MUST |
| GET | `/stats` | yes | MUST |
| GET | `/sync/progress` | yes | rmshelf extension |
| POST | `/profile` | yes | MUST |
| GET | `/passcode/resets` | yes | STUB |
| POST | `/passcode/resets/:uuid/approve` | yes | STUB |
| DELETE | `/passcode/resets/:uuid` | yes | STUB |
| GET | `/integrations` | yes | MUST |
| POST/PUT/DELETE | `/integrations[/:id]` | yes (POST/PUT admin) | MUST |
| GET | `/integrations/root` | admin | rmshelf |
| GET | `/screenshare/room` | yes | MUST |
| GET | `/screenshare/offer`, `/screenshare/room/:id` | yes | MUST |
| POST | `/screenshare/room/:id/answer` | yes | MUST |
| DELETE | `/screenshare/room/:id` | yes | MUST |
| GET | `/users` | admin | STUB |
| POST/PUT | `/users` | admin | STUB |
| GET/DELETE | `/users/:id` | admin | STUB |
| POST | `/integrations/test`, `/integrations/:id/test` | admin | rmshelf |
| GET | `/integrations/:id/sync`, `/sync/conflicts`, `/sync/history` | owner | rmshelf |
| POST | `/integrations/:id/sync/now`, `/sync/conflicts/:rowid/dismiss` | owner | rmshelf |
| POST | `/integrations/:id/sync/pause`, `/sync/resume` | admin (owner) | rmshelf |
| GET | `/audit?limit=N` | admin | MUST |
| GET/PUT | `/storage` | admin | rmshelf |
| POST | `/storage/test` | admin | rmshelf |
| POST | `/storage/migrate` | admin | rmshelf |
| GET | `/storage/migration` | admin | rmshelf |
| POST | `/storage/migration/cancel` | admin | rmshelf |
| POST | `/restart` | admin | rmshelf |

Not called by the UI (skip): `GET /profile` (Profile reads the JWT), `GET /sync`,
`GET /documents/:id/metadata`, `/integrations/:id/explore|metadata|download/*`.
The Home page has **no** stats endpoint. It computes every tile and the chart from
`GET /documents`.

### POST /login — MUST

Request `{"email": "a@b.c", "password": "...", "code": "123456"}` (`code` optional).
- 200: `text/plain` body = JWT, plus the auth cookie.
- 401 `{"error":"Invalid email or password"}` on bad credentials, 400 on bad JSON.
- 401 `{"error":"2fa_required"}` when the password is correct, the user has 2FA on, and `code`
  is missing or wrong. `code` is a TOTP code or a recovery code. A wrong password never reveals
  whether 2FA is on.

### Storage settings (rmshelf extension, Settings > Storage)

Admin only (403 `forbidden` otherwise). `PUT /storage` and `POST /storage/test` share the
credential rate limit (`RATE_LIMIT_PER_MIN`, per IP). The secret is never returned.

- `GET /storage` -> the saved config (what applies after a restart), the running one and flags:
  ```json
  {"backend": "s3", "source": "settings", "endpoint": "https://x.r2.cloudflarestorage.com",
   "bucket": "rmshelf", "region": "auto", "pathStyle": true, "keyId": "AKIA...", "secretSet": true, "prefix": "",
   "active": {"backend": "local", "source": "environment", "...": "same fields"},
   "restartRequired": true, "supervised": true, "blobCount": 1234}
  ```
  `source` is `settings` once a `storage_backend` row exists in the SQLite `settings` table,
  else `environment` (`STORAGE_BACKEND`, `S3_*`). `supervised` = running under systemd
  (`INVOCATION_ID` set). `blobCount` = rows in the blob index (all users). `prefix` = the folder
  in the bucket (`S3_PREFIX`, settings key `s3_prefix`), normalized to `""` or `"a/b/"`.
- `PUT /storage` `{"backend": "local"|"s3", "endpoint", "bucket", "key", "secret", "region", "pathStyle", "prefix"}`
  (`prefix` optional: trimmed, no leading slash, one trailing slash; `..`, `.`, empty parts or
  control characters give 400 `S3_PREFIX "..." is not a valid folder...`)
  validates like the environment config (plus: the endpoint starts with `http://` or `https://`),
  saves and answers like `GET`. An empty `key` or `secret` keeps the saved value. 400
  `{"error": "S3 needs: endpoint, secret"}` on bad input. It never moves or deletes data. Audit:
  `storage.configured` (backend, endpoint, bucket[/prefix]).
- `POST /storage/test` (same body) puts, reads and deletes `<prefix>users/_probe/blobs/<uuid>` in the
  bucket, 10 s timeout, no retries. 200 `{"ok": true, "ms": 84}` or
  `{"ok": false, "ms": 12, "error": "Access denied. Check the access key and secret.", "detail": "403 Forbidden: ..."}`
  (`detail` has the secret and key replaced by `***`, max 300 chars). 400 when `backend` is not `s3`.
  Audit: `storage.tested` (`ok 84 ms, <endpoint> <bucket>[/<prefix>]` or `failed, ...`).
- `POST /storage/migrate` (same body as `PUT /storage`; an empty `key` or `secret` reuses the saved
  one) starts a live move of every blob from the running storage to this one, with no restart.
  Old and new storage each use their own `prefix`, so a move between two folders of one
  bucket works. It validates, refuses the storage already in use (400 `rmshelf already keeps files there...`)
  and runs the `/storage/test` probe first (400 `{"error": "<hint>", "detail": "<scrubbed>"}`
  when it fails). 409 while a move runs. 202 `{"id": "<uuid>"}`. During the move, writes and
  deletes go to the new storage first, then the old one, then the index. Each blob is copied
  under a per-name lock and checked by size against the index. A final sweep checks every row,
  then the target becomes the saved config (the `settings` rows) and the running backend at
  once. Old data is never deleted. If the new storage fails (3 tries per blob), the move
  fails and the old storage stays active; a user write is never refused because of it. A move
  that was running when the process stopped resumes at boot (the target waits in the
  `storage_pending` setting). Audit: `storage.migration.started`, `.finished`, `.failed`,
  `.cancelled` (`<from> -> <to>`, counts, bytes) and `storage.switched`.
- `GET /storage/migration` -> the latest move, 404 when there was none:
  ```json
  {"id": "…", "state": "copying", "total": 580, "done": 142, "bytes": 39845888,
   "from": {"backend": "local", "path": "/var/lib/rmshelf/users"},
   "to": {"backend": "s3", "endpoint": "https://x.r2.cloudflarestorage.com", "bucket": "rmshelf", "prefix": ""},
   "startedAt": "2026-12-03T08:06:09Z"}
  ```
  `state`: `copying`, `verifying`, `done`, `failed`, `cancelled`. `error` (first line plain,
  then the scrubbed detail) and `finishedAt` appear when they apply. Never a key or secret.
  `GET /storage` also carries this object as `migration` (or `null`).
- `POST /storage/migration/cancel` -> the job, now `cancelled`; the old storage stays active.
  409 when no move runs. `/storage/migrate` and the cancel share the credential rate limit.
- `POST /restart` -> 202, then the process exits 0 and systemd (`Restart=always`) starts it
  again. 409 when not `supervised`. Audit: `server.restart`.

### Two-factor authentication (rmshelf extension)

All need a web session. Wrong codes and passwords answer **400** (never 401, which makes the UI
sign out).
- `GET /2fa` → `{"enabled": bool, "recoveryCodesLeft": n}`.
- `POST /2fa/setup` → `{"secret": base32, "otpauthUri": "otpauth://totp/rmshelf:<id>?...", "qrSvg": "<svg ...>"}`.
  Stores a pending secret. 400 when 2FA is already on.
- `POST /2fa/enable` `{"code"}` → `{"recoveryCodes": [8 × "xxxxx-xxxxx"]}` (shown once). 400 on a
  wrong code or without a pending secret.
- `POST /2fa/disable` `{"password", "code"}` (`code` = TOTP or recovery code) → 200. 400 on a
  wrong password or code.
- `DELETE /users/:id/2fa` (admin) → 200, 403 for non-admins, 404 for an unknown user.

### GET /logout — MUST

Clears the cookie (`Max-Age=-1`). 200, empty body. The UI ignores the result.

### POST /register — MUST (installer only)

Accepted only when the peer address is `127.0.0.1` / `::1`; else
`403 {"error":"Registrations are closed"}`. Request `{"email": "...", "password": "..."}`.
- 200: `{"userid": "...", "email": "...", "isAdmin": true}` (body not used by the installer).
- 400 `{"error":"already taken"}` if the user exists.
- rmshelf rule: the **first** registered user becomes admin.

### HEAD / — MUST

Session check on app load. 200 if the token is valid, else 401.

### GET /documents — MUST

Used by Documents (tree, breadcrumbs, search) and Home (every stat).

```json
{
  "Entries": [
    { "id": "f1", "name": "Books", "isFolder": true,
      "lastModified": "2026-12-01T10:00:00Z",
      "children": [
        { "id": "d1", "name": "Dune.epub", "type": "epub",
          "lastModified": "2026-11-30T09:12:00Z", "size": 1048576 }
      ] }
  ],
  "Trash": []
}
```

- Top-level keys are capitalised `Entries` and `Trash` (both arrays, never `null`).
- Folder: `id`, `name`, `isFolder: true`, `lastModified`, `children` (array, may be empty).
- Document: `id`, `name`, `type` (`"notebook" | "pdf" | "epub"`; anything else counts as
  "Other"), `lastModified` (RFC 3339), `size` (bytes, number). No `isFolder` key (or `false`).
- Optional `shared: true` on a folder shows a shared badge.
- Home reads: file count, folder count, sum of `size`, max `lastModified`, per-week counts,
  per-`type` counts, 6 most recent files.
- Order: folders first, then by name (UI re-sorts anyway).
- Items whose parent is `"trash"` go in `Trash`. Orphans go in `Entries`.

### GET /documents/:id[?type=pdf|epub|rmdoc] — MUST

Default `type=pdf`. Body: the file bytes, `application/octet-stream`.
- `pdf`: an imported PDF with the tablet's ink drawn on, in the tablet's page order (inserted
  pages appear, deleted ones do not); without ink, the original byte for byte. lopdf runs in a
  child process (`rmshelf annotate-worker`, at most 2, killed after 60 s); if it fails, or the
  PDF is over `INTEGRATIONS_MAX_UPLOAD_MB`, the original is served and the failure logged.
  Otherwise a notebook rendered to a vector PDF
  (v6 pen strokes and highlighter, typed text as plain Helvetica with latin glyphs only, and the
  built-in Blank/lined/grid/dots templates; no text styles, no group offsets, custom templates
  draw blank). The PDF is cached as `export-cache/<index hash>.v<RENDER_VERSION>.pdf` (a PDF
  without ink or that failed leaves a `.noink`/`.failed` marker), and the first write after
  start deletes cached files of other renderer versions. The viewer loads
  `/ui/api/documents/:id` directly with react-pdf.
- `pdf` + `pages=N` (notebooks only): just the first N pages, rendered fresh and never cached.
  The viewer shows it while the full PDF loads.
- `epub`: the original EPUB. The tablet's sibling `.pdf` for an EPUB is blank pages, so the
  viewer asks for this and renders it with epub.js.
- `rmdoc`: the .rmdoc zip, with `Content-Disposition: attachment; filename="<id>.rmdoc"`.
- 500 with JSON error if export fails.

### POST /documents/upload — MUST

`multipart/form-data`: `parent` (folder id, or `"root"` = top level), one or more `file`
parts. File extensions arrive lower-cased (`.pdf`, `.epub`, `.rmdoc`, `.zip`).
- 200: JSON array of the created docs (the UI ignores the content, but it must be JSON).
- 409: `{"error": "document already exists", "docId": "<existing id>"}`. The UI deletes
  `docId` and retries the upload once.
- Other errors: JSON `{"error": "..."}`.

### PUT /documents — MUST (rename + move)

Request `{"documentId": "d1", "name": "New name", "parentId": ""}`. `parentId` `""` = root,
`"trash"` = trash. 200 on success. On failure the UI shows the response text.

### DELETE /documents/:id — MUST

200, empty body. Works for folders too (Folder.jsx deletes each selected item).

### POST /folders — MUST

Request `{"name": "Books", "parentId": ""}` (`""` = root). 200 with JSON of the new folder
(e.g. `{"id": "...", "name": "Books"}`).

### GET /newcode — MUST

200, a JSON **string**: `"abcdefgh"` (8-char one-time pairing code). The Connect page
shows a 5-minute countdown, so the code must stay valid for at least 5 minutes.

### GET /stats — MUST

Per-user server stats for the Home page.

```json
{"version":"0.1.0","uptimeSeconds":42,"devices":1,"lastSync":"2026-12-03T10:00:00.123456789Z",
 "storageBytes":84213,"blobCount":12,"documents":3,"folders":1}
```

- `version`: server crate version. `uptimeSeconds`: since process start.
- `devices`: paired devices of the caller. `lastSync`: time of the last root write (RFC 3339), or `null`.
- `storageBytes`/`blobCount`: sum and count of the caller's blob files.
- `documents`/`folders`: visible items (not deleted, not in trash).

Admins only (Admin > Health), three more keys. Non-admins get exactly the keys above.

```json
{"tablets":[{"description":"reMarkable 2","created":"2026-12-03T10:00:00Z"}],
 "lastTabletActivity":"2026-12-03T10:00:00.123Z",
 "foldersBytes":[{"name":"Books","bytes":84213},{"name":null,"bytes":1200}]}
```

- `tablets`: the caller's paired devices, oldest first. There is no last-seen column.
- `lastTabletActivity`: `sync_stats.last_activity` (last blob or root write), or `null`.
  Web uploads also stamp it.
- `foldersBytes`: live document bytes per top-level folder, largest first. `name: null` = files
  at the library root. Trash is excluded.

### GET /sync/progress — rmshelf extension (live import progress)

Per-user, cookie auth (401 without). The Files page polls it every 2 s while visible and shows
"Importing from tablet" while `active` is true.

```json
{"documents_in_tree":3,"blobs_stored":12,"bytes_received":84213,
 "last_activity":"2026-12-03T10:00:00.123Z","active":true}
```

- `documents_in_tree`: documents (not folders, not deleted, not in trash) in the current root.
  Counted again only when the root changed since the last count.
- `blobs_stored`/`bytes_received`: count and byte sum of the caller's blobs.
- `last_activity`: last blob write/delete or root write (RFC 3339), or `null`.
- `active`: `last_activity` is less than 60 s ago.
- Cheap: counters in the `sync_stats` table, kept exact by SQLite triggers on `blobs` and `roots`
  (same transaction as the index row, once per write also during a storage move). Created and
  backfilled from `blobs` on the first start of a version that has it. Never scans storage.

### POST /profile — MUST (change password)

Request `{"userid": "<JWT UserID>", "currentPassword": "...", "newPassword": "..."}`.
- 200 with the user JSON on success.
- 400 `{"error":"Invalid email or password"}` on a wrong current password.
- 400 if `userid` is not the caller.

### Passcode resets — STUB

- `GET /passcode/resets` → `200 []`. Item shape if ever built:
  `{"RequestID": "uuid", "DeviceID": "...", "DeviceName": "...", "Created": "RFC3339"}`.
  Polled every 5 s, so it must stay cheap.
- `POST .../:uuid/approve`, `DELETE .../:uuid` → `404 {"error":"not found"}`.

### Integrations — MUST (providers `localfs`, `nextcloud`, `webdav`, `ftp` and `sftp`)

Integrations belong to the user who made them (Go `.userprofile` model). Only an admin can
create or edit one, because a `localfs` integration exposes a server directory; an admin makes
it for their own account and pairs their own tablet. Tablet side: PROTOCOL.md 10.1.

- Object: `{"ID":"<uuid>","Name":"...","Provider":"localfs","Path":"<relative path>"}`.
  Go binds the request JSON case-insensitively, and the UI sends lower-case keys
  (`name`, `provider`, `path`); rmshelf accepts both spellings.
- `GET /integrations` → `200` array of the caller's integrations, oldest first.
- `POST /integrations` `{"name","provider","path"}` → `200` the object.
- `PUT /integrations/:id` → `200` the updated object. Not yours or unknown → `404`.
- `DELETE /integrations/:id` → `202` empty. Not yours or unknown → `404`. Files stay on disk.
- `GET /integrations/root` (admin) → `200 {"root":"<absolute INTEGRATIONS_DIR_ROOT>"}`.
- Errors (JSON `{"error": msg}`):
  - non-admin POST/PUT → `403 {"error":"Only an admin can add or change a directory integration."}`;
    non-admin `GET /integrations/root` → `403 {"error":"forbidden"}`.
  - another provider (not `localfs`, `nextcloud`, `webdav`, `ftp`, `sftp`) → `501 {"error":"provider not supported"}`, also on
    any `PUT` of a saved row whose provider this build does not know (e.g. written by a newer
    version), even one naming a known provider, so its config is never dropped; such a row is
    still listed and can be deleted.
  - empty name → `400 {"error":"Name is required."}`.
  - bad path (absolute, `..`, outside the root after symlinks) → `400 {"error":"Pick a folder inside the root. Do not use .. or start with /."}`.
- `path` empty = the root itself. A missing folder is created (only under the checked part).
- Audit: `integration.created`, `integration.updated`, `integration.deleted` (detail: name and
  relative path, never the absolute server path).

### Nextcloud integration

`provider: "nextcloud"` takes these fields in `POST`/`PUT /integrations` (`path` is not used):
`url` (http(s), no user info, query or fragment), `user`, `appPassword` (write-only), `mappings`
(`[{id?, remotePath, rmFolder}]`; `remotePath` like `Books/Shelf`, no `..`; `rmFolder` a folder
id, `""` = all files, which only works as the single mapping; mappings may not overlap),
`allowInsecureHttp`, and the sync settings (next section). `userId` is stored: create/update logs in
once to learn it, and a failed login → `400 {"error":"Nextcloud login failed: ..."}`.
- Response: `{..., "Nextcloud": {url, user, userId, mappings, allowInsecureHttp, direction,
  intervalMin, debounceMin, paused, keepVersions, secretSet}}`. `appPassword` is never returned;
  `secretSet` says whether one is stored. Every provider's secrets (`appPassword`, `password`) are
  stored encrypted with `DATADIR/.secrets_key`; one that cannot be decrypted (another key) reads as
  `secretSet: false`, a blank one on `PUT` then answers `400` as if none were saved, and the tablet's
  file access answers `409` without contacting the server.
- A blank or missing `appPassword` on `PUT` keeps the saved one only when `url` and `user` are
  unchanged; otherwise `400 "Enter an app password."`. A missing `provider` on `PUT` keeps the saved one. A different `provider` replaces the integration's whole config: the old `path` or Nextcloud settings and the stored app password are dropped, and its sync state goes with it (the app password must be sent again).
- `http://` is refused (`400 "Use https:// or allow clear-text http explicitly."`) unless the host
  is localhost or a private-network address (not link-local; the literal host is judged), or `allowInsecureHttp` is true.
- A mapping without `id` gets one; one that pairs the same two folders as before keeps its id and
  its sync state. Changing the server, the account or a mapping's folders drops that state.
- Settings (`direction` `off|nc_to_rm|rm_to_nc|both`, `intervalMin` 1-1440, `debounceMin` 0-1440,
  `keepVersions` 0-1000, `paused`): new integrations default to `both`/15/10/0; omitted keys on `PUT`
  keep their value; invalid → `400`.
- `POST /integrations/test` (form as is) and `POST /integrations/:id/test` (a blank password is the
  saved one only when `url` and `user` equal the stored ones, as for `PUT`; else `400 "Enter an app password."`) — admin only (`403`), `localfs` → `400 "Connection test is not available for local folders."`, a provider this build does not know (also a saved row's) `501`, unknown id `404`. 10 s budget, `200`
  `{"ok", "checks":[{"name","ok","message"}]}` with checks `Sign in`, `Trash bin`, one per mapping,
  and `Clean up`. Messages never contain the app password.
- Audit label: name and URL, never the password.
- `provider: "webdav"` (any WebDAV server; tablet file access only, no sync): `url` (the files root),
  `user`, `password` (write-only), `path` (folder under `url`, `""` = `url`; no `..`), `allowInsecureHttp`
  (same `http://` rule as Nextcloud). Response key `WebDAV`: `{url, user, path, allowInsecureHttp,
  secretSet}`; `password` is never returned. A blank `password` on `PUT` keeps the saved one only when
  `url` and `user` are unchanged, else `400 "Enter the password."`. Errors: no user name →
  `400 "Enter the WebDAV user name."`; save lists the folder first → `400 "WebDAV sign-in failed: ..."`.
  Test (same endpoints as above, same 10 s budget): checks `Sign in` and `Folder /<path>`; messages
  never contain the password. The UI sends the form as `{name, provider, url, user, password, path,
  allowInsecureHttp}`. Audit label: name, URL and path, never the password.
- `provider: "ftp"`: `host`, `port` (`0`/absent = 21, or 990 for implicit), `mode` (`ftps-explicit`
  default, `ftps-implicit`, or `ftp` only with `allowInsecureFtp: true`, else `400`), `user`, `password`
  (write-only, no control characters), `path` (under the login folder). Response key `FTP`, with
  `secretSet`; blank `password` keeps the saved one only for the same host, port, user and TLS state.
  Save signs in and opens the folder; test checks `Sign in` (says whether TLS is on) and `Folder /<path>`
  (open, write and delete a probe). Tablet file access (no sync), one connection per request: listing
  uses MLSD, or LIST on servers without it (30 s per browse); downloads have no `Content-Length`;
  uploads go to a hidden `.rmshelf-upload-<uuid>` and are renamed to the first free name (from a listing,
  checked again by MLST; a file created in the instant between check and rename can be replaced). A refused
  write → `502 "FTP server refused access"`, and the hidden file is removed.
  The UI sends `{name, provider, host, port, mode, user, password, path, allowInsecureFtp}`; port is
  prefilled by mode (21, or 990 for implicit) and `allowInsecureFtp` is only sent ticked for plain FTP,
  which shows a warning that the password and files travel unencrypted. The PASV address the server
  announces is ignored (the data connection goes to the control host). Audit label: never the password.
- `provider: "sftp"`: `host`, `port` (`0`/absent = 22),
  `user`, `auth` (`password` default, or `key`), `password`, `privateKey` (OpenSSH format) and `passphrase`
  (all three write-only), `path` (under the login folder), `hostKey` (`SHA256:...` as `ssh-keygen -l`
  prints it; other forms → `400`). Response key `SFTP` with `passwordSet`, `privateKeySet`,
  `passphraseSet`, `secretSet` (for the chosen `auth`) and the read-only `keyEncrypted`. Blank secrets
  keep the saved ones only for the same host, port and user (a passphrase only with the saved key); a
  blank `hostKey` keeps the pinned one for the same host and port. Host key: with none pinned, test and
  save stop after the key exchange, before anything about the account is sent: test answers one failed
  `Host key` check, save `400 {"error","hostKey"}`; both carry the server's fingerprint in `hostKey`.
  The admin checks it against the server and sends it back as `hostKey`, which then is pinned. A
  different key later is refused the same way (the error names both) until the new fingerprint is sent.
  Save failures after that also answer `400 {"error","hostKey"}`. Tablet: browse, download and upload (a changed host key → `502` before sign-in);
  paths resolved by the server must stay in the folder, PDF/EPUB only, no dot files, else `404`. Upload
  never overwrites: the file is created only where nothing (a link included) has the name, else `a (2).pdf`
  and so on; `INTEGRATIONS_MAX_UPLOAD_MB` applies, and a file left half-written by a failed upload is removed.
  UI form: host, port (22), user, a Password / Private key switch (key: textarea for the OpenSSH key plus an
  optional passphrase; a blank secret on edit shows "Saved; leave empty to keep it" when `secretSet` /
  `passphraseSet` and host, port, user (and auth) are unchanged), folder. Only the chosen auth's secrets are sent.
  Host-key flow: *Test connection* works without a pinned key and shows the fingerprint from `hostKey`; the
  admin compares it (`ssh-keygen -lf`) and ticks "I've checked this fingerprint", which sends it as `hostKey`.
  Save needs a confirmed key (the form refuses without one; a `400` with `hostKey` shows the fingerprint the
  same way). Editing host or port drops the pin. If the server's key differs from the pinned one the form
  shows both fingerprints (the API gives no key type, so compare with every `ssh_host_*_key.pub`) and a separate "Accept new key" button; nothing is accepted without that click.
- Rate limit: `POST`/`PUT /integrations` and both test endpoints share the credential bucket (`RATE_LIMIT_PER_MIN`, `429` + `Retry-After`), because they sign in to the admin-chosen URL.

### Nextcloud sync

Owner-only (anyone else's integration is a `404`); `{id}` is a Nextcloud integration. Settings are
edited with `PUT /integrations/{id}` (admin), as `direction`, `intervalMin`, `debounceMin`,
`keepVersions` and `paused`. A background tick (30 s) runs the due mappings, one run per
integration at a time; after a failed run the wait doubles per failure, up to 6 h.

- `GET …/sync` → `{settings, running, mappings: [{id, remotePath, rmFolder, lastRun, counts, lastError, failures, nextDue, trashOk, held}]}`.
- `POST …/sync/now` → `202` and the run goes on in the background; `409` while one is running or the sync is paused, `400` when direction is `off`.
- `POST …/sync/pause`, `POST …/sync/resume` (admin) → `{paused}`. Pause stops the next runs; a run already going finishes.
- `GET …/sync/conflicts` → `[{rowid, mapping, path, docId, docName, lastSynced}]`; `POST …/sync/conflicts/{rowid}/dismiss` → `204` (`404` if it is none).
- `GET …/sync/history?before=&limit=` (limit 1-200, default 50) → `{items, next}`, newest first; pass `next` as `before` for the following page.
- Audit: a run that moves or trashes something logs `integration.sync` (counts only, scheduled or manual), pause and resume `integration.sync.paused` / `integration.sync.resumed`, a dismissed conflict `integration.sync.conflict_dismissed` (ids only). The sync log is pruned with the audit log.

### Screenshare

Only while `SCREENSHARE=true` (else `404 {"error":"not found"}`); anyone else's room is a `404`.
The browser's client id is `web-` plus a hash of its session id, never the cookie.

- `GET /screenshare/room` → `{roomId, clients, iceServers}` of the newest room, or
  `404 {"error":"no active session"}`. The page polls it every 2 s and joins on 2xx.
- `GET /screenshare/room/:id` → `{roomId, createdAt, clients}` or `404`.
- `GET /screenshare/offer` → broadcasts `{"type":"request-offer","clientId"}` to the tablet (it
  clears older messages), then waits for the tablet's offer to this browser and its ICE candidates
  (300 ms quiet, at most 3 s), all within 30 s. → `200 {roomId, messages: [{type, seq, clientId,
  targetClientId?, payload}], iceServers}`, `504 {"error":"timeout waiting for offer"}`, or `404`
  when the room is gone. 10 a minute per user (`429` + `Retry-After`), one open at a time per
  browser: a newer request (a reload) ends the older one with `409 {"error":"replaced by a newer offer
  request"}`.
- `POST /screenshare/room/:id/answer` `{targetClientId, payload}` → `202`, relayed to that device
  only. `payload` must be an object and `targetClientId` the room's tablet (`400`); 64 KiB (`413`).
- `DELETE /screenshare/room/:id` → `204`. The stop sticks: for 10 min the tablet's keepalive on
  that id gets `404` instead of re-creating the room, also when the server had already forgotten it.
  No message is sent to the tablet (10.2 has none). The record is in memory: a server restart forgets it.

### Users (admin) — STUB

Admin middleware: non-admin → `403 {"error":"forbidden"}`.
- `GET /users` → `200` array of all users:
  `{"userid", "email", "name", "isAdmin", "CreatedAt", "totpEnabled"}`.
- `POST /users`, `PUT /users`, `GET/DELETE /users/:id` → `501 {"error":"not supported"}`.

### GET /audit — admin (audit log)

Non-admin → `403 {"error":"forbidden"}`. `limit`: default 100, max 500 (clamped). Newest first:

```json
[{"id":12,"at":"2026-12-03T10:00:00.123456789Z","user":"me@example.com","ip":"127.0.0.1",
  "event":"login.failure","detail":"wrong password"}]
```

Events: `login.success`, `login.failure` (`user` = attempted email, never the password),
`user.created`, `device.paired`, `device.removed`, `document.deleted` (web UI deletes only),
`2fa.enabled`, `2fa.disabled`, `2fa.failure`, `integration.created|updated|deleted`, `integration.sync`,
`integration.sync.paused|resumed|conflict_dismissed`. `detail` is capped at 500 chars.
