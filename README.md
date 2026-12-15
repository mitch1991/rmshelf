<p align="center"><img src="ui/public/favicon.svg" width="72" height="72" alt=""></p>

<h1 align="center">rM Shelf <sup><kbd>BETA</kbd></sup></h1>

Self-hosted reMarkable cloud, rebuilt in Rust.

- One small static binary (~9 MB), no runtime dependencies
- Embedded, beautiful web UI (Dropbox-inspired)
- SQLite + content-addressed blob storage
- Speaks the reMarkable sync protocol (v3/v4) — works with stock firmware
- Install anywhere: `curl -fsSL https://raw.githubusercontent.com/imkarthikk/rmshelf/master/install.sh | sh`

![A handwritten notebook open in the web viewer](docs/img/screenshot-notebook.png)

| | |
|---|---|
| ![Home with library stats and weekly activity](docs/img/screenshot-home.png) | ![A PDF open in the viewer](docs/img/screenshot-pdf.png) |
| Home: library stats and weekly activity | PDFs open right in the browser |
| ![Library health with paired tablets and storage by folder](docs/img/screenshot-health.png) | ![Files with the sidebar collapsed](docs/img/screenshot-collapsed.png) |
| Health: paired tablets and storage by folder | Files, with the sidebar collapsed |

Screenshots show a demo library with made-up documents.

Status: in daily use. Verified end to end on 2026-12-03 with a paired reMarkable tablet (pairing, full library sync of 311 documents, and a PDF uploaded in the web UI that appeared and rendered on the tablet). Still under active development.

## Quickstart

Server install: `curl -fsSL https://raw.githubusercontent.com/imkarthikk/rmshelf/master/install.sh | sh`

The installer asks six short steps (admin, network, storage, review, install, done) and writes nothing until you pick Install. It needs only `sh`, `curl` and systemd. `RMSHELF_YES=1` with the `RMSHELF_*` variables runs it unattended, and `NO_COLOR`, `TERM=dumb` and non-UTF-8 locales get a plain fallback. Re-run it to upgrade: it keeps the JWT secret, so tablets stay paired.

| | |
|---|---|
| ![Password prompt with strength hint](docs/img/installer-password.png) | ![Arrow-key choice menu](docs/img/installer-choice.png) |
| ![Review before anything is written](docs/img/installer-review.png) | ![Success card with URLs and next steps](docs/img/installer-done.png) |

From source (Rust + pnpm):

```sh
make release                      # builds ui/dist, then target/release/rmshelf (UI embedded)
JWT_SECRET_KEY=$(openssl rand -hex 32) PORT=3100 DATADIR=./data target/release/rmshelf
curl -s -d '{"email":"me@example.com","password":"..."}' http://127.0.0.1:3100/ui/api/register  # first user = admin, loopback only
```

Open http://localhost:3100, sign in, and pair the tablet with the code on the Connect page.

Docker (linux/amd64 and linux/arm64; build the image yourself, none is published yet):

```sh
docker build -t rmshelf .
docker run -d --name rmshelf -p 3100:3000 -v rmshelf-data:/data -e STORAGE_URL=https://rm.example.com rmshelf
docker exec rmshelf curl -s -d '{"email":"me@example.com","password":"..."}' http://127.0.0.1:3000/ui/api/register  # first user = admin
```

Register accepts loopback only, and a mapped port reaches the container from the bridge IP, so create users from inside the container with `docker exec`.
The image runs as uid `10001`, listens on `3000`, and keeps all state in the `/data` volume (`rmshelf.db`, blobs, `.jwt_secret`, `.secrets_key`, integration files).

| Env | Default | Meaning |
|---|---|---|
| `PORT` | `3100` (`3000` in Docker) | HTTP port |
| `DATADIR` | `./data` (`/data` in Docker) | SQLite DB and blobs |
| `JWT_SECRET_KEY` | generated into `DATADIR/.jwt_secret` | Keep it stable, or every pairing breaks |
| `STORAGE_URL` | `https://local.appspot.com` | Public HTTPS URL the tablet reaches |
| `RUST_LOG` / `LOGLEVEL` | `info` | Log filter |
| `RATE_LIMIT_PER_MIN` | `5` | Login/register/pairing attempts per IP per minute, `0` = off |
| `TRUSTED_PROXY` | unset | `true` = take the client IP from `X-Forwarded-For` |
| `PUBLIC_TLS` | unset | `true` = send HSTS (set it when users reach rM Shelf over HTTPS) |
| `INTEGRATIONS_DIR_ROOT` | `DATADIR/files` | The only folder tablets can browse and upload to (Settings > Integrations). Created on first use |
| `INTEGRATIONS_MAX_UPLOAD_MB` | `200` | Largest file a tablet can save into an integration folder |
| `STORAGE_BACKEND` | `local` | `local` (blobs under `DATADIR`) or `s3` (see below) |
| `SCREENSHARE` | unset | `true` = offer screen share to tablets (OS 3.27+): issues the `screenshare` scope and serves `/screenshare/v1`. Tablets pick it up on their next token refresh |
| `ICE_SERVERS` | Google STUN | Screen share WebRTC servers, a JSON array such as `[{"urls":["turn:turn.example.com:3478"],"username":"u","credential":"p"}]`. STUN is enough on one network; across the internet you need TURN |
| `BLOB_ENCRYPTION` | `none` | Experimental scaffold, see Security. Not used for blobs yet |

## Security

- **Rate limit.** `POST /ui/api/login`, `POST /ui/api/register` and `POST /token/json/2/device/new` share one token bucket per client IP: `RATE_LIMIT_PER_MIN` attempts (default 5) as a burst, refilled at the same rate. Over the limit the server returns `429` with `Retry-After` (seconds) and `{"error": ...}`. The buckets live in memory, and idle ones are dropped after a minute.
- **Integrations (Directory in file system).** A tablet can browse, download and upload files in a server folder. Every integration folder sits inside `INTEGRATIONS_DIR_ROOT`; ids with `..`, absolute paths or symlinks that lead out get `404`. Only an admin can create or edit an integration, and it belongs to the admin's own account. Uploads never overwrite (`name (2).pdf`) and are capped by `INTEGRATIONS_MAX_UPLOAD_MB`. For Nextcloud integrations see [Nextcloud folder sync](#nextcloud-folder-sync); its app password is encrypted at rest (see Integration secrets below). For a plain WebDAV folder see [WebDAV folders](#webdav-folders). For FTP/FTPS see [FTP / FTPS folders](#ftp--ftps-folders). For SFTP (host key pinned, you confirm its fingerprint) see [SFTP folders](#sftp-folders).
- **Client IP.** The TCP peer address. Behind a reverse proxy, set `TRUSTED_PROXY=true` so the limit uses the last `X-Forwarded-For` entry (the one your proxy adds). Only set it when a proxy is always in front, or clients can forge the header. Register still refuses any request with forwarded headers.
- **Headers.** Every response has `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin` and a `Permissions-Policy` that blocks camera, microphone and geolocation. HTML responses add a strict `Content-Security-Policy` (`'self'` only; the inline theme script is allowed by its SHA-256, computed at startup).
- **HSTS.** `Strict-Transport-Security: max-age=31536000` only with `PUBLIC_TLS=true`. rM Shelf speaks plain HTTP, so TLS comes from your proxy.
- **Audit log.** Admin > Activity (`GET /ui/api/audit`, admin only) lists sign-ins (success and failure; a failure records the attempted email, never the password), new users, paired and removed tablets, documents deleted from the web UI, 2FA changes, and integration changes and Nextcloud sync runs (`integration.*`, counts only), each with time and client IP (same rule as the rate limit). Deletes made on the tablet are not logged. Entries older than 180 days are removed at startup.

- **Two-factor authentication (TOTP).** Opt-in per user, for web sign-in only. Tablets and paired devices are not affected. RFC 6238: SHA1, 6 digits, 30 s, ±1 step. A code works once (replay is refused).
  - Set up: Profile > Two-factor authentication > Set up. Scan the QR code (or type the key) in an authenticator app, then enter the 6-digit code.
  - Recovery: after setup you see 8 one-time recovery codes, once. Save them. On the sign-in code step, choose "Use a recovery code". To get new codes, turn 2FA off and on again.
  - Turn off: Profile > Turn off, with your password and a code (or a recovery code).
  - Admin reset: Admin > Members > the shield button on a user with the 2FA badge, for someone who lost both the phone and the recovery codes.
  - Storage: the base32 secret is stored as-is in `DATADIR/rmshelf.db`. Recovery codes are stored as SHA-256 hashes. Protect `DATADIR` (it also holds `.jwt_secret`).
- **Blob encryption (experimental scaffold).** `src/encryption.rs` has XChaCha20-Poly1305 `encrypt`/`decrypt` and a key file `DATADIR/.blob_key` (created on first use, mode 0600) when `BLOB_ENCRYPTION=xchacha20`. It is **not** wired into blob reads and writes yet: setting the variable changes nothing today. Do not depend on it.
- **Integration secrets.** Nextcloud app passwords, WebDAV/FTP passwords and SFTP passwords, private keys and passphrases are encrypted at rest in `DATADIR/rmshelf.db` with XChaCha20-Poly1305 (stored as `enc:v1:...`, each bound to its integration and field, so a value copied into another row does not decrypt). The key is `DATADIR/.secrets_key` (32 random bytes, hex, mode 0600), created on first start; secrets saved by an older version are encrypted at the next start. They are never sent to the browser (the API only says `secretSet`), never logged or audited, and scrubbed from error messages.
  - **Back up `.secrets_key` together with `rmshelf.db`.** A database restored without its key keeps everything except the saved secrets: those integrations show the password as not set (with one warning per integration in the log), are never signed in to with a blank password (the tablet gets `409`, a Nextcloud sync run fails with a clear error), and need the password entered again. Keep both in the same protected place: anyone holding both can decrypt the secrets.
  - **Downgrading** to a version before this one after it has started once: the older version would send the encrypted text as the password and every integration fails to sign in. Enter each integration's password again there, or restore a backup from before the upgrade.
  - No key rotation yet. To replace the key: stop rM Shelf, delete `.secrets_key`, start it, and enter each integration's password again.

## S3 storage (Cloudflare R2, MinIO, AWS)

With `STORAGE_BACKEND=s3`, blobs go to a bucket under `[S3_PREFIX]users/<uid>/blobs/<sha256>`, the same layout as on disk.
SQLite (`DATADIR/rmshelf.db`) stays local: it holds the sync root, history and the blob index, so keep `DATADIR` on a disk and back it up.
`STORAGE_URL` is unrelated: it stays the public URL the tablet reaches.

| Env | Default | Meaning |
|---|---|---|
| `S3_ENDPOINT` | required | R2: `https://<account-id>.r2.cloudflarestorage.com`, MinIO: `http://host:9000` |
| `S3_BUCKET` | required | Bucket name (create it first) |
| `S3_KEY` / `S3_SECRET` | required | Access key ID and secret |
| `S3_REGION` | `auto` | R2 uses `auto`. AWS needs the real region |
| `S3_PATH_STYLE` | `true` | `false` for virtual-hosted URLs (`bucket.endpoint`) |
| `S3_PREFIX` | empty | Folder in the bucket. `rmshelf` and `rmshelf/` both store under `rmshelf/users/...`. Empty = bucket root (the old layout). `..` and control characters stop the server at start |

The server refuses to start when `s3` is set and a required value is missing. The installer asks for these when you pick `s3`
(non-interactive: `RMSHELF_STORAGE=s3 RMSHELF_S3_ENDPOINT=.. RMSHELF_S3_BUCKET=.. RMSHELF_S3_KEY=.. RMSHELF_S3_SECRET=..`, optional `RMSHELF_S3_PREFIX=..`).

**Cloudflare R2.** In the Cloudflare dashboard, create a bucket (R2 > Create bucket), then an API token
(R2 > Manage API tokens > Create API token) with **Object Read & Write** on that bucket. Copy the Access Key ID and
Secret Access Key, and the account ID from the R2 overview page. In `/etc/rmshelf.env`:

```sh
STORAGE_BACKEND=s3
S3_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com
S3_BUCKET=rmshelf
S3_KEY=<access key id>
S3_SECRET=<secret access key>
S3_REGION=auto
S3_PATH_STYLE=true
```

Or in the web UI: Settings > Storage > Cloudflare R2, fill in the account ID, bucket, access key ID and secret, press
"Test connection", then save (region `auto` and path-style URLs are set for you, under Advanced).

**One bucket, several servers.** `S3_PREFIX` (Settings > Storage > Advanced > "Folder in the bucket") keeps each
rM Shelf instance, or other data, in its own folder of one bucket. Two instances on one R2 bucket:

```sh
# server A, /etc/rmshelf.env            # server B, /etc/rmshelf.env
S3_BUCKET=shared                        S3_BUCKET=shared
S3_PREFIX=home                          S3_PREFIX=office
# objects: home/users/<uid>/blobs/...   # objects: office/users/<uid>/blobs/...
```

Each instance only reads and writes under its own folder. A live move (below) can also move files from one folder to another in the same bucket.

**From the web UI.** Settings > Storage sets the same values, with a "Test connection" button. One rule decides which config wins:
once you save there, the settings in `DATADIR/rmshelf.db` win over every `STORAGE_BACKEND` / `S3_*` variable; before that, the environment applies.
The S3 secret is stored as-is in `rmshelf.db` (like the 2FA secrets): protect `DATADIR`. Storage is read at start, so a change applies after a restart.
Under systemd the page has a "Restart now" button (the unit uses `Restart=always`). Otherwise restart rM Shelf yourself.

**Switch storage with your files (no downtime).** When you save a different storage in Settings > Storage
(disk to a bucket, a bucket to disk, or one bucket to another), the dialog asks what to do with your files:

- **Move my files to the new storage** (recommended, the default when there are files). rM Shelf copies every blob in the
  background while it keeps serving tablets and the web UI. New writes go to both storages during the move. When every file
  is in the new storage with the right size, rM Shelf checks them all once more and switches on the spot: no restart.
  The page shows the progress and has a Cancel button. If the new storage fails, the move stops and rM Shelf keeps using the
  old storage. A move cut short by a restart continues on its own at the next start.
- **Switch without moving** saves the settings for the next restart. Files already stored stay where they are.

Your old files are always left in place. Delete them yourself once you are happy. An empty library switches right away.

**Offline: move a local install to S3 from the command line.** `rmshelf migrate --to s3` still works with the server stopped:

1. Save the S3 settings in Settings > Storage (do not restart yet), or set `STORAGE_BACKEND=s3` and `S3_*` in `/etc/rmshelf.env`.
2. Stop the server and copy the blobs, with the same environment as the service:
   ```sh
   sudo systemctl stop rmshelf
   sudo sh -c 'set -a; . /etc/rmshelf.env; rmshelf migrate --to s3'
   sudo systemctl start rmshelf
   ```

`rmshelf migrate --to s3` copies every blob in the index from `DATADIR/users/<uid>/blobs/` to the bucket, one at a time. It skips objects
already in the bucket with the same size, checks the size after each upload, prints a summary (copied, skipped, failed, bytes), and exits
non-zero when any copy failed. It never deletes local files and is safe to run again. If a bad S3 setting stops documents from loading, fix it
in Settings > Storage (or choose This server's disk) and restart: sign-in and the admin pages do not need the bucket.

Tests: `cargo test`, `scripts/audit-check.sh`, `scripts/totp-check.sh`, `scripts/sync-walk.sh` (against a running server), `BIN=target/debug/rmshelf scripts/conformance.sh`,
`scripts/s3-test.sh` (S3 backend against a throwaway MinIO container, needs Docker),
`scripts/nextcloud-test.sh` (Nextcloud sync against a throwaway Nextcloud container, needs Docker),
`scripts/remote-fs-test.sh` (WebDAV, FTPS and SFTP folders against throwaway rclone containers, needs Docker, openssl and ssh-keygen; ports `DAV_PORT`, `FTP_PORT`, `SFTP_PORT`, `PORT` can be changed).
The script makes its own CA and host keys at run time and starts rM Shelf with `SSL_CERT_FILE` pointing at that CA. This is a test-only override: rM Shelf's FTPS and its HTTPS clients (Nextcloud, WebDAV, S3) all load the system roots (`rustls-native-certs`), and that variable replaces them for the whole process, so a real deployment should add the CA to the system store instead. `EXTRA_DOCKER_ARGS` adds arguments (e.g. a label) to the `docker run` of each server. Containers carry the label `rmshelf-test=remote-fs` and are removed when the script ends.

## WebDAV folders

Settings > Integrations > WebDAV lets a tablet browse, download and upload files in one folder on any WebDAV server (no two-way sync, unlike Nextcloud). The tablet sees it as a `localfs` integration.

1. Add a WebDAV integration with the server URL (the WebDAV files root), user name, password and an optional folder under it. **Test connection** signs in and checks the folder; saving does the same.
2. Clear-text `http://` is refused, except for localhost and private network addresses, unless **Allow clear-text http** is ticked (the password then crosses the network unencrypted). Redirects are never followed.
3. Leaving the password blank when editing keeps the saved one only for the same URL and user name. It is encrypted at rest (see Integration secrets under Security), never sent to the browser and scrubbed from errors.
4. Only PDF and EPUB files are listed. Tablet uploads never overwrite (`name (2).pdf`) and obey `INTEGRATIONS_MAX_UPLOAD_MB`.

## FTP / FTPS folders

Settings > Integrations > FTP / FTPS lets a tablet browse, download and upload files in one folder on an FTP server (no two-way sync). The tablet sees it as a `localfs` integration.

1. Add an FTP / FTPS integration with host, port, security mode, user name, password and an optional folder under the login folder. The mode is **FTPS explicit** (default, port 21), **FTPS implicit** (port 990) or **plain FTP**. **Test connection** signs in, opens the folder and writes and removes a probe file; saving signs in and opens the folder.
2. Plain FTP is refused unless **Allow plain FTP** is ticked: the password and every file then cross the network unencrypted. Prefer FTPS.
3. Leaving the password blank when editing keeps the saved one only for the same host, port, user name and TLS state. It is encrypted at rest (see Integration secrets under Security), never sent to the browser and scrubbed from errors.
4. Only PDF and EPUB files are listed. Tablet uploads never overwrite (`name (2).pdf`) and obey `INTEGRATIONS_MAX_UPLOAD_MB`.

**Security notes**
- FTPS checks the server certificate against the system root certificates. A self-signed or expired certificate is refused (the test shows a TLS error), so the connection is protected against a man in the middle; use a certificate from a trusted CA.
- The address a server announces for the data connection (PASV) is ignored; data always goes to the host you configured, so a server cannot point rM Shelf at another machine.
- FTP has no atomic "create only if missing". An upload goes to a hidden file, then is renamed to the first free name after a check; a file created by someone else in the instant between check and rename can be replaced.

## SFTP folders

Settings > Integrations > SFTP lets a tablet browse, download and upload files in one folder on an SSH server (no two-way sync). The tablet sees it as a `localfs` integration.

1. Add an SFTP integration with host, port (22), user name, **Password** or **Private key** (an OpenSSH key, optionally with its passphrase) and an optional folder under the login folder.
2. **Confirm the host key.** Press **Test connection**: rM Shelf connects, shows the server's fingerprint (`SHA256:...`) and sends nothing else. Compare it with the server's own, then tick **I've checked this fingerprint**; only then can you save. Get it from the server with `ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub` (the form shows no key type, so match the fingerprint against all of them), or from anywhere with `ssh-keyscan host | ssh-keygen -lf -`. The fingerprint is pinned; if the server's key later differs, connections are refused until you review both fingerprints and click **Accept new key**.
3. Leaving a secret blank when editing keeps the saved one only for the same host, port and user name. Passwords, private keys and passphrases are encrypted at rest (see Integration secrets under Security), never sent to the browser and scrubbed from errors. Use a key made for rM Shelf, with access to that folder only.
4. Only PDF and EPUB files are listed. Tablet uploads never overwrite (`name (2).pdf`) and obey `INTEGRATIONS_MAX_UPLOAD_MB`. Paths are resolved on the server and must stay inside the folder, so a link cannot lead out of it.
5. **ECDSA P-521 keys used with 0.3.4 or older: replace them.** Releases up to 0.3.4 shipped `ecdsa` 0.17.0 / `p521` 0.14.0, whose P-521 signing can leak the private key ([RUSTSEC-2026-0675](https://rustsec.org/advisories/RUSTSEC-2026-0675), [RUSTSEC-2026-0662](https://rustsec.org/advisories/RUSTSEC-2026-0662)). rM Shelf signs only with the SFTP private key you give it, so if that key is `ecdsa-sha2-nistp521`, treat it as exposed: make a new key, swap it in the server's `authorized_keys` and paste it into the integration. Ed25519, RSA and P-256/P-384 keys, server host keys (only checked, never used to sign) and sign-in tokens are not affected.

## Nextcloud folder sync

Settings > Integrations > Nextcloud pairs Nextcloud folders with rM Shelf folders and keeps them in step. The same integration also lets a tablet browse, download and upload files in those Nextcloud folders (it sees the integration as a `localfs` one, so no tablet change is needed).

**Setup**
1. In Nextcloud: Personal settings > Security > Devices & sessions > create an **app password**. Use it, never the account password.
2. Turn on the **Deleted files** app in Nextcloud. Sync only deletes through the trash bin; without it, deletes are held (nothing is removed) and Test connection says so.
3. In rM Shelf: add a Nextcloud integration with the server URL, user name, app password and at least one **mapping** (Nextcloud folder such as `Books/Shelf`, and an rM Shelf folder or "All files"). Mappings may not overlap, and "All files" only works alone. Press **Test connection**: it signs in, checks the trash bin, and writes and removes a `.rmshelf-probe-<uuid>` file in each mapped folder.
4. Pick a **direction** (`both`, Nextcloud to rM Shelf, rM Shelf to Nextcloud, or off), the check interval (default 15 min), the edit delay (default 10 min) and how many versions to keep (default 0 = all). **Sync now**, **Pause** and **Resume** are on the integration row; conflicts and history have their own tabs.

**Rules**
- Files are matched by Nextcloud file id, so renames and moves follow on both sides. Only PDF and EPUB files sync.
- Nothing is ever overwritten. A change on one side becomes a **new version** next to the old one, named `Name (Nextcloud 2025-01-31 14.05 UTC)` in rM Shelf (a document name has no extension) or `Name (rmshelf 2025-01-31 14.05 UTC).pdf` in Nextcloud. A change on both sides is not merged: the Nextcloud edit is imported into rM Shelf as a `(Nextcloud ...)` version and the rM Shelf edit is exported to Nextcloud as a `(rmshelf ...).pdf` version, so each side ends up with both edits and the original untouched. Versions do not stack suffixes.
- A local edit is exported only after its content stayed unchanged for the edit delay (debounce). With `keepVersions` set to N, older versions of one document beyond N are removed.
- Deletes and trashing follow across when the Nextcloud trash bin is on; a document you trash in rM Shelf goes to the Nextcloud trash bin.
- Notebooks are exported as rendered PDFs and annotated PDFs as PDFs with the ink drawn on. EPUB annotations are not rendered. The render is an approximation of the tablet's own, so expect small differences.
- Nextcloud is polled every interval; `notify_push` is not used.

**Security**
- The **app password is encrypted at rest** with `DATADIR/.secrets_key` (see Integration secrets under Security): back that file up with `rmshelf.db`. It is never sent to the browser (the API only says `secretSet`), never logged, and scrubbed from error messages. Protect `DATADIR` and its backups, and revoke the app password in Nextcloud if they leak.
- The URL is chosen by an admin and the server calls it, so it can reach internal hosts (SSRF). Only admins can set it. Redirects are **not followed**, so credentials are never forwarded elsewhere.
- Clear-text `http://` is refused, except for localhost and private network addresses (not link-local, e.g. `169.254.169.254`; judged by the literal host in the URL, never a resolved address), unless the integration sets `allowInsecureHttp`. Leaving the app password blank when editing keeps the saved one only for the same URL and user name.
- Tablet uploads to Nextcloud never overwrite (`name (2).pdf`) and obey `INTEGRATIONS_MAX_UPLOAD_MB`.

**Not yet for WebDAV, FTP or SFTP.** Two-way sync needs Nextcloud's stable file ids, folder ETags, guarded moves and deletes (`If-Match`) and trash bin, which plain WebDAV, FTP and SFTP lack or only partly offer, so it is deferred. [docs/REMOTE_SYNC.md](docs/REMOTE_SYNC.md) records the gap, a design for later, its risks and open questions.

## License

AGPL-3.0, see [LICENSE](LICENSE).
