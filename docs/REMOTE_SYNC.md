# Two-way sync for WebDAV, FTP and SFTP: known gap

Status: **not implemented, deferred** (decided 2026-12-07). WebDAV, FTP/FTPS and SFTP integrations
give the tablet file access only (browse, download, no-overwrite upload). Two-way folder sync
exists for Nextcloud only; `/ui/api/integrations/{id}/sync*` answers `400` for other providers.

This note records why, and the design worked out so far, so the work can start from it later.

## Why the Nextcloud engine does not carry over

The engine (`src/ncsync.rs`, `src/ncsync_run.rs`, `src/ncsync_sched.rs`,
`src/integrations/ncsync_api.rs`) relies on three Nextcloud-only features:

| Need | Nextcloud | Plain WebDAV / FTP / SFTP |
|---|---|---|
| Identity that survives renames and moves | `oc:fileid` (`nc_sync.remote_fileid`) | none: only the path |
| Change detection | ETags; a folder ETag changes with anything below it, so unchanged folders are not listed again | WebDAV: `getetag` on some servers, files only; FTP: MLST size + mtime; SFTP: stat size + mtime (seconds) |
| Safe MOVE/DELETE ("only if unchanged since the scan") | `If-Match` | none |
| Recoverable delete (`keepVersions`, deletes) | trash bin (`trash_ok`; without it deletes are `held`) | none |

The engine never overwrites a file in place (exports and versions always get a new name), so only
MOVE, DELETE and version pruning need a guard.

## Design for later

1. **Remote-store interface.** The engine talks to a store (list, stat, get, create-new, mkdir,
   move, remove, `recoverable()`, capability flags such as `stable_ids` and `deep_dir_versions`)
   instead of `Dav`. Nextcloud is the first store, with no change in behaviour. Errors stay
   `DavError`. Config, scheduler and sync API become provider-neutral; the `nc_sync*` tables keep
   their names (`origin = 'nextcloud'` then means "remote").
2. **Identity = path; version = size + mtime.** The relative path goes in `remote_fileid`; the
   version token is `e:<etag>` where a WebDAV server sends one, else `s<size>:m<mtime>`. A rename
   on the server is delete + create. When rmshelf moves a remote folder, the ids of all rows below
   it are rewritten in the same transaction. If only the mtime changed, the file is hashed and
   compared with the stored payload: equal means no new version. No protocol here offers a
   reliable content hash (FTP `HASH` is non-standard, SFTP has none in russh-sftp).
3. **`.rmshelf-versions/` instead of a trash bin.** A delete or a pruned version is renamed to
   `<mapping>/.rmshelf-versions/<YYYY-MM-DD HH.MM UTC>/<path>`, never overwriting; if the folder
   cannot be created, deletes are held. A `versionsDays` setting purges old folders by the date in
   their name. Scans and tablet listings already skip dot folders.
4. **Conflict detection.** Detected: any size or mtime change since the last sync, and an edit
   between the scan and a MOVE/DELETE (the store re-stats just before the operation and answers
   like a `412`, so the edit is kept and marked a conflict). Limitations to document: an edit that
   keeps size and mtime is missed; a millisecond window remains between re-stat and operation;
   FTP `RNTO` overwrites on some servers.
5. **Per protocol.** WebDAV: MOVE with `Overwrite: F`, plus `If-Match` when an ETag exists.
   FTP: sync requires MLST/MLSD (exact UTC times, RFC 3659), refused with a clear `400`
   otherwise; LIST times are never used. SFTP: plain v3 rename (refuses an existing target),
   never `posix-rename`; every path stays under the realpath'd folder.
6. **Connections.** No idle pool: one session per mapping run, reused for all its operations and
   reconnected once if it drops; a failed operation is redone by the next run (intent log).

## Risks

- A rename on the server re-imports the file; the old document, with its ink, goes to the
  rmshelf trash.
- Every run lists every folder (no folder ETags): slow for very large trees.
- `.rmshelf-versions/` grows on the server until purged.
- A folder that suddenly lists empty (e.g. storage not mounted) reads as "everything deleted".
  Nextcloud has the same risk today.

## Open questions

- Detect server renames (one file gone, one new, same size and mtime in the same run) so the ink
  stays linked?
- Guard against mass deletes (hold all deletes when a run would trash most synced items)?
- Default for `versionsDays` (30 days was proposed).

## Rough PR plan (each under 500 lines)

1. Store interface, Nextcloud implementation, no behaviour change.
2. Provider-neutral config, scheduler and sync API (still Nextcloud only).
3. Path identity, version token, re-stat guard, in-memory test store.
4. `.rmshelf-versions/` and `versionsDays`.
5. WebDAV store. 6. FTP store. 7. SFTP store.
8. UI and docs. 9. End-to-end checks in `scripts/remote-fs-test.sh` and CI.
