# Two-way sync for WebDAV, FTP and SFTP: known gap

Status: **not implemented, deferred** (decided 2026-12-07). WebDAV, FTP/FTPS and SFTP integrations
give the tablet file access only (browse, download, no-overwrite upload). Two-way folder sync
exists for Nextcloud only; `/ui/api/integrations/{id}/sync*` answers `400` for other providers.

This note records why, and the design worked out so far, so the work can start from it later.

## Why the Nextcloud engine does not carry over

The engine (`src/ncsync.rs`, `src/ncsync_run.rs`, `src/ncsync_sched.rs`,
`src/integrations/ncsync_api.rs`) relies on four Nextcloud features that plain WebDAV, FTP and
SFTP lack or only partly offer:

| Need | Nextcloud | Plain WebDAV / FTP / SFTP |
|---|---|---|
| Stable file ids that survive renames and moves | `oc:fileid` (`nc_sync.remote_fileid`) | none: only the path |
| Folder ETags that change with anything below them (unchanged folders are not listed again) | yes | none |
| Safe MOVE/DELETE ("only if unchanged since the scan") | `If-Match` on file ETags | WebDAV: `If-Match` when the server sends ETags (`getetag`, files only); FTP/SFTP: none, only size + mtime (MLST, stat) to compare |
| Recoverable delete (`keepVersions`, deletes) | trash bin (`trash_ok`; without it deletes are `held`) | none |

The engine never overwrites a file in place (exports and versions always get a new name), so only
MOVE, DELETE and version pruning need a guard.

## Design for later

1. **Remote-store interface.** The engine talks to a store (list, stat, get, create-new, mkdir,
   move, remove, `recoverable()`, capability flags such as `stable_ids` and `deep_dir_versions`)
   instead of `Dav`. Nextcloud is the first store, with no change in behaviour. Stores return a
   provider-neutral `StoreError` (`NotFound`, `Exists`, `PreconditionFailed`, `Transient`, `Auth`,
   `Other`); each store maps its own errors (`DavError`, FTP reply codes, SFTP status codes, SSH
   disconnects) into it, so the engine's conflict and retry logic does not depend on HTTP.
2. **Provider-neutral config, scheduler and API.** Each `nc_sync` row records its identity kind
   (`fileid` or `path`) in a new column added through the `db.rs` schema pattern; existing rows
   are `fileid`. The engine refuses a row whose kind differs from the store's, so a path is never
   read as a file id or the other way round. Changing an integration's provider drops its sync
   state, as changing its server already does (`update_integration`).
3. **Identity = path; version = size + mtime.** The relative path is the identity; the version
   token is `e:<etag>` where a WebDAV server sends one, else `s<size>:m<mtime>`. A rename on the
   server is delete + create. When rmshelf moves a remote folder, the ids of all rows below it are
   rewritten in the same transaction. If only the mtime changed, the file is hashed and compared
   with the stored payload: equal means no new version. No protocol here offers a reliable content
   hash (FTP `HASH` is non-standard, SFTP has none in russh-sftp).
4. **Mass-delete guard.** With path-only identity, a folder that suddenly lists empty or shrinks
   (storage not mounted, wrong permissions, an FTP server showing another root after a reconnect)
   would read as "everything deleted" and send every synced document, with its ink, to the rM
   Shelf trash. A run therefore holds all its deletes (both directions) when a previously
   non-empty mapped folder lists empty, or when it would delete more than half of the mapping's
   synced items (and more than 10). Held deletes are reported in the run status; they go ahead
   once a later run no longer trips the guard, or when the owner confirms them.
5. **`.rmshelf-versions/` instead of a trash bin.** A delete or a pruned version is renamed to
   `<mapping>/.rmshelf-versions/<YYYY-MM-DD HH.MM.SS UTC> <run id>/<path>`: one folder per run,
   so two runs in the same minute never share one. Inside a run, a target that already exists
   gets ` (2)`, ` (3)` … picked the same way as for uploads; the store confirms the target is
   missing just before the rename. If the versions folder cannot be created, deletes are held. A
   `versionsDays` setting purges old folders by the date in their name. Scans and tablet listings
   already skip dot folders.
6. **Conflict detection.** Detected: any size or mtime change since the last sync, and an edit
   between the scan and a MOVE/DELETE (the store re-stats just before the operation and answers
   `PreconditionFailed`, so the edit is kept and marked a conflict). Limitations to document: an
   edit that keeps size and mtime is missed; there is a time-of-check/time-of-use window between
   the re-stat and the operation of at least one network round trip (seconds if the connection is
   re-established in between), and an edit inside it is lost to the move or delete.
7. **Per protocol.**
   - WebDAV: MOVE with `Overwrite: F`, plus `If-Match` when an ETag exists.
   - FTP: sync requires MLST/MLSD (exact UTC times, RFC 3659), refused with a clear `400`
     otherwise; LIST times are never used. FTP has no "rename only if the target is missing", and
     `RNTO` overwrites on some servers. Every rename (moves, versions folder) is guarded: the
     target name is unique (versions: per-run folder; moves: first free name), and MLST confirms
     it is missing just before `RNTO`. What remains is the same check-then-rename race as for
     uploads (see Risks).
   - SFTP: plain v3 `SSH_FXP_RENAME`, never `posix-rename@openssh.com`. **Assumption:** the server
     refuses a rename onto an existing file, as the v3 draft says. OpenSSH does this with
     link()+unlink(), but falls back to a racy stat+rename on filesystems without hard links, and
     other servers may overwrite. The store therefore also checks the target is missing before the
     rename, and the end-to-end tests check the real servers' behaviour. Every path stays under the
     realpath'd folder.
8. **Connections.** No idle pool: one session per mapping run, reused for all its operations and
   reconnected once if it drops; a failed operation is redone by the next run (intent log).

## Risks

- A rename on the server re-imports the file; the old document, with its ink, goes to the
  rmshelf trash.
- Every run lists every folder (no folder ETags): slow for very large trees.
- `.rmshelf-versions/` grows on the server until purged.
- A folder that lists empty or shrinks reads as mass deletes; the guard (design item 4) holds
  them, but a smaller loss below its threshold still syncs as deletes. Nextcloud has the same risk
  today without the guard.
- FTP renames, and SFTP renames on servers that ignore the v3 rule, can overwrite a file someone
  else creates at the target in the moment between the check and the rename.
- The time-of-check/time-of-use window (design item 6) can lose a remote edit made during it.

## Open questions

- Detect server renames (one file gone, one new, same size and mtime in the same run) so the ink
  stays linked?
- Mass-delete guard thresholds (half and more than 10 were proposed), and whether Nextcloud
  should get the guard too.
- Default for `versionsDays` (30 days was proposed).

## Rough PR plan (each under 500 lines)

1. Store interface and `StoreError`, Nextcloud implementation, no behaviour change.
2. Provider-neutral config, scheduler and sync API (still Nextcloud only); identity kind per row.
3. Path identity, version token, re-stat guard, mass-delete guard, in-memory test store.
4. `.rmshelf-versions/` (per-run folder, free-name renames) and `versionsDays`.
5. WebDAV store. 6. FTP store. 7. SFTP store.
8. UI and docs.
9. End-to-end checks in `scripts/remote-fs-test.sh` and CI, including a rename onto an existing
   file on each server, which must be refused.
