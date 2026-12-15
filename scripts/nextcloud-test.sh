#!/usr/bin/env bash
# Nextcloud two-way folder sync end to end: a throwaway Nextcloud container (sqlite) and a real
# rmshelf server, driven through occ, WebDAV, the web API and a tablet client written in python.
# Scenarios: import, export (PDF, notebook, annotated PDF), rename and move both ways, delete -> trash
# both ways (Nextcloud trash bin over DAV, rmshelf trash), simultaneous edits -> versions on both sides,
# and trash bin disabled -> deletes held, reported in the status and in Test connection.
# Usage: scripts/nextcloud-test.sh   (needs docker, curl, python3, cargo; ports NC_PORT (8089) and PORT (3126))
# IMAGE: Nextcloud image (apache variant, auto-installs on sqlite); the CI job reads the default from here.
set -Eeuo pipefail +B
cd "$(dirname "$0")/.."
IMAGE=${IMAGE:-nextcloud:32-apache}
NAME=rmshelf-nextcloud
NC_PORT=${NC_PORT:-8089}
PORT=${PORT:-3126}
NC=http://127.0.0.1:$NC_PORT
B=http://127.0.0.1:$PORT
ADMIN_PW=nc-admin-pw-$RANDOM$RANDOM
USER_PW=nc-user-pw-$RANDOM$RANDOM
PID=; T=$(mktemp -d)
cleanup() {
  [ -z "$PID" ] || { kill "$PID"; wait "$PID"; } 2>/dev/null || true
  docker rm -f -v $NAME >/dev/null 2>&1 || true
  rm -rf "$T"
}
trap cleanup EXIT

pass=0
ok() { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
# the log is masked: the app password must never reach the CI output
fail() {
  trap - ERR
  printf 'FAIL %s\n' "$1" >&2
  [ ! -f "$T/server.log" ] || tail -n 40 "$T/server.log" | sed "s/${TOKEN:-@@none@@}/***/g" >&2
  exit 1
}
trap 'fail "line $LINENO: $BASH_COMMAND"' ERR
expect() { [ "$2" = "$3" ] && ok "$1" || fail "$1: expected [$3], got [$2]"; }

# --- Nextcloud
docker rm -f -v $NAME >/dev/null 2>&1 || true
# the build overlaps with the Nextcloud install
docker run -d --name $NAME --label rmshelf-test=nextcloud -p "127.0.0.1:$NC_PORT:80" \
  -e SQLITE_DATABASE=nc -e NEXTCLOUD_ADMIN_USER=admin -e NEXTCLOUD_ADMIN_PASSWORD="$ADMIN_PW" \
  -e NEXTCLOUD_TRUSTED_DOMAINS="127.0.0.1:$NC_PORT" "$IMAGE" >/dev/null
cargo build -q
occ() { docker exec -u www-data "$@" ; }
for _ in $(seq 120); do
  occ $NAME php occ status 2>/dev/null | grep -q 'installed: true' && break
  sleep 2
done
occ $NAME php occ status 2>/dev/null | grep -q 'installed: true' || { docker logs $NAME 2>&1 | tail -n 30; fail "Nextcloud did not install"; }
# the entrypoint goes on after the install (trusted domains, Apache): wait until HTTP answers too
for _ in $(seq 60); do curl -sf "$NC/status.php" | grep -q '"installed":true' && break; sleep 1; done
curl -sf "$NC/status.php" | grep -q '"installed":true' || fail "Nextcloud does not answer over HTTP"
occ -e NC_PASS="$USER_PW" -e OC_PASS="$USER_PW" $NAME php occ user:add --password-from-env --display-name=Alice alice >/dev/null
TOKEN=$(occ -e NC_PASS="$USER_PW" -e OC_PASS="$USER_PW" $NAME php occ user:auth-tokens:add --password-from-env alice | tail -n 1 | tr -d '[:space:]')
[[ $TOKEN =~ ^[A-Za-z0-9]{72}$ ]] || fail "no app password in the occ output"
ok "Nextcloud $IMAGE up, user alice with an app password"

# the password goes through a file, not the command line
printf 'machine 127.0.0.1 login alice password %s\n' "$TOKEN" >"$T/netrc"
dav() { m=$1; p=$2; shift 2; curl -s -o "$T/dav" -w '%{http_code}' -X "$m" --netrc-file "$T/netrc" "$@" "$NC/remote.php/dav/$p"; }
dav_ok() { c=$(dav "$@") || true; case $c in 2*) ;; *) fail "DAV $1 $2: $c" ;; esac; }
# names under a Nextcloud folder, one per line
ls_nc() { c=$(dav PROPFIND "files/alice/$1" -H 'Depth: 1') || true; [ "$c" = 207 ] || fail "PROPFIND $1: $c"; python3 -I -c '
import re,sys,urllib.parse as u
for h in re.findall(r"<d:href>([^<]*)</d:href>", open(sys.argv[1]).read()): print(u.unquote(h).rstrip("/").split("/")[-1])' "$T/dav"; }
trash_nc() { c=$(dav PROPFIND trashbin/alice/trash -H 'Depth: 1') || true; [ "$c" = 207 ] || fail "trash PROPFIND: $c"; cat "$T/dav"; }

# --- rmshelf
PORT=$PORT DATADIR="$T/data" JWT_SECRET_KEY=nc-test RATE_LIMIT_PER_MIN=0 target/debug/rmshelf >"$T/server.log" 2>&1 & PID=$!
for _ in $(seq 120); do curl -sf -o /dev/null "$B/health" && break; kill -0 $PID || fail "rmshelf exited"; sleep 0.25; done
curl -sf -o /dev/null "$B/health" || fail "rmshelf does not answer"
U=$B/ui/api
json='content-type: application/json'
curl -sf -o /dev/null -H "$json" -d '{"email":"admin@x","password":"pw"}' "$U/register"
curl -sf -o /dev/null -c "$T/jar" -d '{"email":"admin@x","password":"pw"}' "$U/login"
web() { m=$1; p=$2; shift 2; curl -sf -X "$m" -b "$T/jar" -H "$json" "$@" "$U$p"; }
J() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

cat >"$T/docs.py" <<'PY'
import json, sys
d = json.load(sys.stdin)
def walk(es, parent, where):
    for e in es:
        print(e["id"], e["name"], parent, where, sep="\t")
        walk(e.get("children", []), e["name"], where)
walk(d["Entries"], "", "entries")
walk(d["Trash"], "", "trash")
PY
docs() { web GET /documents | python3 -I "$T/docs.py"; }
# docid NAME: the id of the live document or folder; docin NAME PARENT WHERE: its place
docid() { docs | awk -F'\t' -v n="$1" '$2 == n && $4 == "entries" { print $1 }'; }
docin() { docs | awk -F'\t' -v n="$1" -v p="$2" -v w="$3" '$2 == n && $3 == p && $4 == w { f = 1 } END { exit !f }'; }
mvdoc() { web PUT /documents -d "{\"documentId\":\"$1\",\"name\":\"$2\",\"parentId\":\"$3\"}" >/dev/null; }

# tablet client: pairs once, then `put` writes a document the way xochitl does (appending to the
# current root index, so documents made through the web API stay)
CODE=$(web GET /newcode | tr -d '"')
DTOK=$(curl -sf -d "{\"code\":\"$CODE\",\"deviceDesc\":\"remarkable\",\"deviceID\":\"RM-nc-test\"}" "$B/token/json/2/device/new")
TTOK=$(curl -sf -X POST -H "Authorization: Bearer $DTOK" "$B/token/json/2/user/new")
cat >"$T/tablet.py" <<'PY'
import hashlib, json, sys, time, urllib.error as ue, urllib.request as ur
if sys.argv[1] == "pdf":  # pdf FILE TEXT: a one-page PDF with a valid xref
    objs = ["<</Type/Catalog/Pages 2 0 R>>", "<</Type/Pages/Kids[3 0 R]/Count 1>>",
            "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<<>>>>"]
    body = "BT 100 700 Td (%s) Tj ET" % sys.argv[3]
    objs.append("<</Length %d>>\nstream\n%s\nendstream" % (len(body), body))
    out = b"%PDF-1.4\n"; offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(out)); out += ("%d 0 obj\n%s\nendobj\n" % (i, o)).encode()
    x = len(out)
    out += ("xref\n0 5\n0000000000 65535 f \n" + "".join("%010d 00000 n \n" % o for o in offs)
            + "trailer<</Size 5/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % x).encode()
    open(sys.argv[2], "wb").write(out); sys.exit()
B, TOK, ID, NAME, FT, PAGES, INK, PDF, RM = sys.argv[1:10]
def call(m, p, data=None, h=None):
    r = ur.Request(B + p, data=data, method=m, headers=dict(h or {}, Authorization="Bearer " + TOK))
    try:
        return ur.urlopen(r, timeout=30).read()
    except ue.HTTPError as e:
        if e.code == 404: return None
        raise
sha = lambda b: hashlib.sha256(b).hexdigest()
pages = [p for p in PAGES.split(",") if p]
ps = [{"id": p, "idx": {"value": "a%d" % i}, "redir": {"value": i}} for i, p in enumerate(pages)]
files = {ID + ".content": json.dumps({"fileType": FT, "cPages": {"pages": ps}}).encode(),
         ID + ".metadata": json.dumps({"visibleName": NAME, "type": "DocumentType", "parent": "",
             "lastModified": str(int(time.time() * 1000)), "version": 1, "deleted": False}).encode()}
if PDF: files[ID + ".pdf"] = open(PDF, "rb").read()
for p in INK.split(","):
    if p: files["%s/%s.rm" % (ID, p)] = open(RM, "rb").read()
lines = ""; digest = b""
for n in sorted(files):
    lines += "%s:0:%s:0:%d\n" % (sha(files[n]), n, len(files[n])); digest += bytes.fromhex(sha(files[n]))
    call("PUT", "/sync/v3/files/" + sha(files[n]), files[n], {"rm-filename": n})
index = "3\n" + lines; dh = hashlib.sha256(digest).hexdigest()
call("PUT", "/sync/v3/files/" + dh, index.encode())
for _ in range(5):  # the root is a compare-and-swap: a lost race is read again, as xochitl does
    root = json.loads(call("GET", "/sync/v4/root"))
    old = call("GET", "/sync/v3/files/" + root["hash"]) or b"3\n"
    keep = [l for l in old.decode().split("\n")[1:] if l and l.split(":")[2] != ID]
    keep.append("%s:80000000:%s:%d:%d" % (dh, ID, len(files), sum(map(len, files.values()))))
    new = ("3\n" + "\n".join(keep) + "\n").encode()
    call("PUT", "/sync/v3/files/" + sha(new), new)
    try:
        call("PUT", "/sync/v3/root", json.dumps({"generation": root["generation"], "hash": sha(new), "broadcast": True}).encode())
        break
    except ue.HTTPError as e:
        if e.code not in (409, 412): raise
else:
    sys.exit("root generation kept changing")
PY
printf '%s' 'cmVNYXJrYWJsZSAubGluZXMgZmlsZSwgdmVyc2lvbj02ICAgICAgICAgIFMAAAAAAgIFHwABLwABPwABTwABVAAAAABsPQAAAAMUEQAAACQAAAAAOAAAAAAAAPA/RAAAAABcHAAAAACAL8QAAEhCAAAIAAD/AADIQgAASEIAAAgAAP9vAAE=' | base64 -d >"$T/ink.rm"
# tablet ID NAME FILETYPE PAGES INKPAGES [PDF]
tablet() { python3 -I "$T/tablet.py" "$B" "$TTOK" "$1" "$2" "$3" "$4" "$5" "${6:-}" "$T/ink.rm"; }
uuid() { python3 -I -c 'import uuid; print(uuid.uuid4())'; }
mkpdf() { python3 -I "$T/tablet.py" pdf "$1" "$2"; }

# --- integration: Books <-> top level, both ways, no edit delay
printf '{"name":"Cloud","provider":"nextcloud","url":"%s","user":"alice","appPassword":"%s","direction":"both","debounceMin":0,"mappings":[{"remotePath":"Books","rmFolder":""}]}' "$NC" "$TOKEN" >"$T/integration.json"
curl -sf -o /dev/null -b "$T/jar" -H "$json" -d "@$T/integration.json" "$U/integrations"
IID=$(web GET /integrations | J 'd[0]["ID"]')
S=/integrations/$IID/sync
# the test endpoint takes the whole form; a blank app password is the saved one (docs/UI_API.md)
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d.pop("appPassword"); print(json.dumps(d))' \
  "$T/integration.json" >"$T/test.json"
dav_ok MKCOL files/alice/Books
expect "Test connection" "$(web POST /integrations/$IID/test -d "@$T/test.json" | J 'd["ok"]')" True

# sync: one run to the end, then it must have left no error
sync_run() {
  sleep 1.1  # lastRun has a one second resolution
  before=$(web GET $S | J 'd["mappings"][0]["lastRun"]')
  web POST $S/now >/dev/null
  for _ in $(seq 120); do
    s=$(web GET $S)
    [ "$(J 'd["running"]' <<<"$s")" = False ] && [ "$(J 'd["mappings"][0]["lastRun"]' <<<"$s")" != "$before" ] && break
    sleep 0.5
  done
  [ "$(J 'd["mappings"][0]["lastRun"]' <<<"$s")" != "$before" ] || fail "sync run did not finish"
}
sync_ok() { sync_run; sync_run; e=$(web GET $S | J 'd["mappings"][0]["lastError"]'); [ "$e" = None ] || fail "sync error: $e"; }

# --- import
mkpdf "$T/a.pdf" "Alpha"
dav_ok PUT files/alice/Books/a.pdf --data-binary "@$T/a.pdf"
sync_ok
[ -n "$(docid a)" ] && ok "import: a.pdf became the document a" || fail "import"
[ "$(curl -sf -b "$T/jar" "$U/documents/$(docid a)" | md5sum)" = "$(md5sum <"$T/a.pdf")" ] && ok "import: bytes equal" || fail "import bytes"

# --- export: PDF, notebook, annotated PDF
mkpdf "$T/p.pdf" "Plain"; mkpdf "$T/n.pdf" "Annotated"
tablet "$(uuid)" plain pdf p1 "" "$T/p.pdf"
tablet "$(uuid)" notes notebook p1,p2 p1
tablet "$(uuid)" ann pdf p1 p1 "$T/n.pdf"
sync_ok
for f in plain.pdf notes.pdf ann.pdf; do ls_nc Books | grep -qx "$f" && ok "export: $f in Nextcloud" || fail "export: $f missing"; done
ls_nc Books | grep -q '^ann (rmshelf .* UTC)\.pdf$' && ok "export: the annotated PDF came as a version, the original stays" || fail "export: no annotated version"
dav_ok GET files/alice/Books/notes.pdf; head -c 5 "$T/dav" | grep -q '%PDF-' && ok "export: the notebook is a PDF" || fail "export: notebook bytes"

# --- rename and move, both ways
mvdoc "$(docid a)" a2 ""
sync_ok
ls_nc Books | grep -qx a2.pdf && ! ls_nc Books | grep -qx a.pdf && ok "rename rmshelf -> Nextcloud" || fail "rename to Nextcloud"
dav_ok MOVE files/alice/Books/plain.pdf -H "Destination: $NC/remote.php/dav/files/alice/Books/plain2.pdf"
sync_ok
docin plain2 "" entries && ok "rename Nextcloud -> rmshelf" || fail "rename to rmshelf"
FID=$(web POST /folders -d '{"name":"Sub","parentId":""}' | J 'd["id"]')
mvdoc "$(docid a2)" "" "$FID"
sync_ok
ls_nc Books/Sub | grep -qx a2.pdf && ok "move rmshelf -> Nextcloud (into Sub)" || fail "move to Nextcloud"
dav_ok MKCOL files/alice/Books/Other
dav_ok MOVE files/alice/Books/plain2.pdf -H "Destination: $NC/remote.php/dav/files/alice/Books/Other/plain2.pdf"
sync_ok
docin plain2 Other entries && ok "move Nextcloud -> rmshelf (into Other)" || fail "move to rmshelf"

# --- delete -> trash, both ways
mvdoc "$(docid a2)" "" trash
sync_ok
! ls_nc Books/Sub | grep -qx a2.pdf && trash_nc | grep -q 'a2.pdf' && ok "delete rmshelf -> Nextcloud trash bin" || fail "delete to Nextcloud trash"
dav_ok DELETE files/alice/Books/Other/plain2.pdf
sync_ok
docin plain2 "" trash && ok "delete Nextcloud -> rmshelf trash" || fail "delete to rmshelf trash"

# --- simultaneous edits: both sides keep their own, each gets the other's as a version
mkpdf "$T/c.pdf" "Gamma"; mkpdf "$T/c2.pdf" "Gamma on Nextcloud"
dav_ok PUT files/alice/Books/c.pdf --data-binary "@$T/c.pdf"
sync_ok
CID=$(docid c)
# Nextcloud first: remote edits are only seen by a poll, but a tablet edit can start a run by itself
dav_ok PUT files/alice/Books/c.pdf --data-binary "@$T/c2.pdf"
tablet "$CID" c pdf p1 p1 "$T/c.pdf"
sync_ok
ls_nc Books | grep -q '^c (rmshelf .* UTC)\.pdf$' && ok "conflict: rmshelf's edit is a version in Nextcloud" || fail "conflict: no rmshelf version"
docs | awk -F'\t' '$2 ~ /^c \(Nextcloud / && $4 == "entries" { f = 1 } END { exit !f }' && ok "conflict: Nextcloud's edit is a version in rmshelf" || fail "conflict: no Nextcloud version"
docin c "" entries && ls_nc Books | grep -qx c.pdf && ok "conflict: both originals stay" || fail "conflict: an original is gone"

# --- trash bin disabled: deletes are held, never done
occ $NAME php occ app:disable files_trashbin >/dev/null
# occ is its own PHP process; Apache may still serve the app from its APCu cache (the image's
# memcache.local), so restart it, then make sure Nextcloud itself no longer has the trash bin
docker restart $NAME >/dev/null
for _ in $(seq 60); do curl -sf "$NC/status.php" | grep -q '"installed":true' && break; sleep 1; done
c=$(dav PROPFIND trashbin/alice/trash -H 'Depth: 0') || true
[ "$c" = 404 ] || fail "Nextcloud still serves the trash bin after app:disable (PROPFIND $c)"
t=$(web POST /integrations/$IID/test -d "@$T/test.json")
[ "$(J 'd["ok"]' <<<"$t")" = False ] && [ "$(J '[c["ok"] for c in d["checks"] if c["name"] == "Trash bin"][0]' <<<"$t")" = False ] && ok "Test connection reports the disabled trash bin" || fail "test connection: $t"
mvdoc "$(docid ann)" "" trash
sync_run
st=$(web GET $S)
[ "$(J 'd["mappings"][0]["held"]' <<<"$st")" -ge 1 ] && ok "status reports the held delete" || fail "status: $st"
[ "$(J 'd["mappings"][0]["trashOk"]' <<<"$st")" = False ] && ok "status reports the trash bin as off" || fail "status trashOk: $st"
ls_nc Books | grep -qx ann.pdf && ok "the held delete did not touch Nextcloud" || fail "ann.pdf deleted without a trash bin"

# --- no secret anywhere it should not be
grep -qF "$TOKEN" "$T/server.log" && fail "app password in the server log" || ok "no app password in the log"
web GET /integrations | grep -qF "$TOKEN" && fail "app password in the integrations list" || ok "no app password in the integrations list"
echo "all $pass checks passed"
