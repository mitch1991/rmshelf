#!/usr/bin/env bash
# WebDAV, FTPS and SFTP tablet file access end to end: throwaway rclone servers (one container per
# protocol, the same folder tree) and a real rmshelf server, driven through the web API and the tablet
# API. Per provider: create, test connection, browse, download a PDF, upload twice (`name (2).pdf`, no
# overwrite), no secret in the integration list. Also: plain FTP refused without the opt-in, and SFTP
# refuses a host key that is not the pinned one.
# FTPS: implicit TLS, the only kind rclone serves once it has a certificate. A CA and a server
# certificate are made at run time (never stored); rmshelf trusts the CA through SSL_CERT_FILE, which
# its system-roots loader reads (no rmshelf option involved).
# Usage: scripts/remote-fs-test.sh   (needs docker, curl, python3, openssl, ssh-keygen, cargo)
# Ports: DAV_PORT (8091), FTP_PORT (2121, data ports FTP_DATA_FROM..+9 = 30100), SFTP_PORT (2222), PORT (3127).
# IMAGE: rclone image; the CI job reads the default from here.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
IMAGE=${IMAGE:-rclone/rclone:1.68.2}
LABEL=rmshelf-test=remote-fs
DAV_PORT=${DAV_PORT:-8091}
FTP_PORT=${FTP_PORT:-2121}
FTP_DATA_FROM=${FTP_DATA_FROM:-30100}
SFTP_PORT=${SFTP_PORT:-2222}
PORT=${PORT:-3127}
B=http://127.0.0.1:$PORT
USER_NAME=reader
PW=rfs-pw-$RANDOM$RANDOM
PID=; T=$(mktemp -d)
# extra `docker run` arguments, e.g. EXTRA_DOCKER_ARGS='--label owner=me' (unquoted, split on spaces)
read -r -a EXTRA <<<"${EXTRA_DOCKER_ARGS:-}"
cleanup() {
  [ -z "$PID" ] || { kill "$PID"; wait "$PID"; } 2>/dev/null || true
  docker ps -aq --filter "label=$LABEL" | xargs -r docker rm -f -v >/dev/null 2>&1 || true
  rm -rf "$T"
}
trap cleanup EXIT

pass=0
ok() { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
# the log is masked: the password must never reach the CI output
fail() {
  trap - ERR
  printf 'FAIL %s\n' "$1" >&2
  [ ! -f "$T/server.log" ] || tail -n 40 "$T/server.log" | sed "s/$PW/***/g" >&2
  exit 1
}
trap 'fail "line $LINENO: $BASH_COMMAND"' ERR
expect() { [ "$2" = "$3" ] && ok "$1" || fail "$1: expected [$3], got [$2]"; }

# --- files and keys, made now
# the folders are written by the container's user, which is ours, so the trap can remove them
mkdir -p "$T/share"/{dav,ftp,sftp}/Books "$T/keys" "$T/tls"
printf '%%PDF-1.4 remote-fs test\n%%%%EOF\n' >"$T/a.pdf"
for p in dav ftp sftp; do cp "$T/a.pdf" "$T/share/$p/Books/a.pdf"; done
ssh-keygen -q -t ed25519 -N '' -f "$T/keys/host1"
ssh-keygen -q -t ed25519 -N '' -f "$T/keys/host2"
fp() { ssh-keygen -lf "$1.pub" | awk '{print $2}'; }
FP1=$(fp "$T/keys/host1"); FP2=$(fp "$T/keys/host2")
# CA + server certificate for 127.0.0.1 (the CA key stays here, the server gets the leaf only)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=rmshelf-test-ca \
  -keyout "$T/tls/ca.key" -out "$T/tls/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=localhost \
  -keyout "$T/tls/key.pem" -out "$T/tls/csr.pem" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\n' >"$T/tls/ext"
openssl x509 -req -in "$T/tls/csr.pem" -CA "$T/tls/ca.pem" -CAkey "$T/tls/ca.key" -CAcreateserial -days 1 \
  -extfile "$T/tls/ext" -out "$T/tls/cert.pem" 2>/dev/null
chmod -R a+rX "$T/keys" "$T/tls"; chmod a+r "$T/keys"/host1 "$T/keys"/host2 "$T/tls/key.pem"

# --- servers
cargo build -q
docker ps -aq --filter "label=$LABEL" | xargs -r docker rm -f -v >/dev/null 2>&1 || true
rc() { # rc NAME [docker args...] -- rclone args...; one container, labelled, running as us
  n=$1; shift; a=()
  while [ "$1" != -- ]; do a+=("$1"); shift; done; shift
  docker run -d --name "rmshelf-rfs-$n" --label "$LABEL" ${EXTRA[@]+"${EXTRA[@]}"} --user "$(id -u):$(id -g)" \
    -e HOME=/tmp "${a[@]}" "$IMAGE" "$@" >/dev/null
}
# the published ports accept TCP before rclone runs, so readiness is probed in the protocol
# ready NAME PROBE...: retries PROBE; a dead container or a timeout prints its log
ready() {
  n=$1; shift
  for _ in $(seq 60); do
    [ "$(docker inspect -f '{{.State.Running}}' "rmshelf-rfs-$n" 2>/dev/null)" = true ] || break
    "$@" >/dev/null 2>&1 && return
    sleep 0.5
  done
  docker logs "rmshelf-rfs-$n" 2>&1 | tail -n 20 >&2
  fail "$n server is not ready"
}
probe_dav() { [ "$(curl -s -o /dev/null -w '%{http_code}' -u "$USER_NAME:$PW" "http://127.0.0.1:$DAV_PORT/")" = 200 ]; }
# implicit FTPS: the greeting comes after the TLS handshake, which must verify against the test CA
probe_ftp() {
  l=$({ sleep 1; echo QUIT; } | timeout 5 openssl s_client -quiet -verify_return_error -CAfile "$T/tls/ca.pem" \
    -connect "127.0.0.1:$FTP_PORT" 2>/dev/null) || true
  [[ $l == 220* ]]
}
# probe_sftp [FINGERPRINT]: the server shows a host key (this one, if given)
probe_sftp() { k=$(ssh-keyscan -p "$SFTP_PORT" 127.0.0.1 2>/dev/null | ssh-keygen -lf - 2>/dev/null) && [[ $k == *"${1:-}"* ]]; }
rc dav -p "127.0.0.1:$DAV_PORT:8080" -v "$T/share/dav:/data" -- \
  serve webdav /data --addr :8080 --user $USER_NAME --pass "$PW"
rc ftp -p "127.0.0.1:$FTP_PORT:2121" -p "127.0.0.1:$FTP_DATA_FROM-$((FTP_DATA_FROM + 9)):$FTP_DATA_FROM-$((FTP_DATA_FROM + 9))" \
  -v "$T/share/ftp:/data" -v "$T/tls:/tls:ro" -- \
  serve ftp /data --addr :2121 --user $USER_NAME --pass "$PW" --public-ip 127.0.0.1 \
  --passive-port "$FTP_DATA_FROM-$((FTP_DATA_FROM + 9))" --cert /tls/cert.pem --key /tls/key.pem
sftp_up() { # sftp_up HOSTKEY FINGERPRINT: (re)starts the SFTP server with this host key
  docker rm -f -v rmshelf-rfs-sftp >/dev/null 2>&1 || true
  rc sftp -p "127.0.0.1:$SFTP_PORT:2222" -v "$T/share/sftp:/data" -v "$T/keys:/keys:ro" -- \
    serve sftp /data --addr :2222 --user $USER_NAME --pass "$PW" --key "/keys/$1"
  ready sftp probe_sftp "$2"
}
sftp_up host1 "$FP1"
ready dav probe_dav; ready ftp probe_ftp
ok "rclone $IMAGE: WebDAV, FTPS and SFTP servers up"

# --- rmshelf; the CA is trusted for FTPS only through the system-roots variable
SSL_CERT_FILE="$T/tls/ca.pem" PORT=$PORT DATADIR="$T/data" JWT_SECRET_KEY=rfs-test RATE_LIMIT_PER_MIN=0 \
  target/debug/rmshelf >"$T/server.log" 2>&1 & PID=$!
for _ in $(seq 120); do curl -sf -o /dev/null "$B/health" && break; kill -0 $PID || fail "rmshelf exited"; sleep 0.25; done
curl -sf -o /dev/null "$B/health" || fail "rmshelf does not answer"
U=$B/ui/api
json='content-type: application/json'
curl -sf -o /dev/null -H "$json" -d '{"email":"admin@x","password":"rfs-admin-pw-1"}' "$U/register" || fail "register"
curl -sf -o /dev/null -c "$T/jar" -d '{"email":"admin@x","password":"rfs-admin-pw-1"}' "$U/login" || fail "login"
# web METHOD PATH [curl args]: prints the body, the status goes to $T/code
web() { m=$1; p=$2; shift 2; curl -s -o "$T/body" -w '%{http_code}' -X "$m" -b "$T/jar" -H "$json" "$@" "$U$p" >"$T/code"; cat "$T/body"; }
code() { cat "$T/code"; }
J() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
CODE=$(curl -sf -b "$T/jar" "$U/newcode" | tr -d '"')
DTOK=$(curl -sf -d "{\"code\":\"$CODE\",\"deviceDesc\":\"remarkable\",\"deviceID\":\"RM-rfs-test\"}" "$B/token/json/2/device/new")
TTOK=$(curl -sf -X POST -H "Authorization: Bearer $DTOK" "$B/token/json/2/user/new")
tab() { m=$1; p=$2; shift 2; curl -s -o "$T/tbody" -w '%{http_code}' -X "$m" -H "Authorization: Bearer $TTOK" "$@" "$B/integrations/v1/$p"; }

# check NAME FORM_JSON SHARE_DIR: the shared tablet checks for one saved integration, whose id is left in IID
check() {
  local name=$1 form=$2 id
  web POST /integrations/test -d "$form" >/dev/null
  [ "$(code)" = 200 ] && [ "$(J 'd["ok"]' <"$T/body")" = True ] && ok "$name: test connection" || fail "$name: test connection $(cat "$T/body")"
  web POST /integrations -d "$form" >/dev/null
  [ "$(code)" = 200 ] || fail "$name: create $(cat "$T/body")"
  IID=$(J 'd["ID"]' <"$T/body")
  [ "$(tab GET "$IID/folders/root")" = 200 ] || fail "$name: browse $(cat "$T/tbody")"
  # the tablet API names files by stem; the extension is in fileType
  [ "$(J '[(f["name"], f["fileType"]) for f in d["files"]]' <"$T/tbody")" = "[('a', 'pdf')]" ] && ok "$name: browse lists a.pdf" || fail "$name: browse $(cat "$T/tbody")"
  id=$(J 'd["files"][0]["id"]' <"$T/tbody")
  [ "$(tab GET "$IID/files/$id")" = 200 ] && cmp -s "$T/tbody" "$T/a.pdf" && ok "$name: download" || fail "$name: download"
  [ "$(tab POST "$IID/files/root?name=up&fileType=pdf" --data-binary one)" = 200 ] || fail "$name: upload $(cat "$T/tbody")"
  [ "$(tab POST "$IID/files/root?name=up&fileType=pdf" --data-binary two)" = 200 ] || fail "$name: upload 2 $(cat "$T/tbody")"
  tab GET "$IID/folders/root" >/dev/null
  [ "$(J 'sorted(f["name"] for f in d["files"])' <"$T/tbody")" = "['a', 'up', 'up (2)']" ] \
    && ok "$name: second upload is up (2).pdf" || fail "$name: names $(cat "$T/tbody")"
  [ "$(cat "$T/share/$3/Books/up.pdf")" = one ] && [ "$(cat "$T/share/$3/Books/up (2).pdf")" = two ] && ok "$name: nothing overwritten on the server" || fail "$name: overwritten"
  # the admin list never carries the password
  web GET /integrations >/dev/null
  grep -qF "$PW" "$T/body" && fail "$name: password in the list" || ok "$name: no password in the list"
}

# --- WebDAV
check WebDAV "{\"name\":\"dav\",\"provider\":\"webdav\",\"url\":\"http://127.0.0.1:$DAV_PORT\",\"user\":\"$USER_NAME\",\"password\":\"$PW\",\"path\":\"Books\"}" dav

# --- FTP: plain is refused without the opt-in, FTPS goes through against the test CA
web POST /integrations -d "{\"name\":\"plain\",\"provider\":\"ftp\",\"mode\":\"ftp\",\"host\":\"127.0.0.1\",\"port\":$FTP_PORT,\"user\":\"$USER_NAME\",\"password\":\"$PW\",\"path\":\"Books\"}" >/dev/null
expect "FTP: plain mode needs the opt-in" "$(code)" 400
grep -q 'allow plain FTP' "$T/body" && ok "FTP: the refusal names the opt-in" || fail "FTP: refused for another reason $(cat "$T/body")"
# positive control: the same form with the opt-in is not refused for that reason
web POST /integrations/test -d "{\"provider\":\"ftp\",\"mode\":\"ftp\",\"allowInsecureFtp\":true,\"host\":\"127.0.0.1\",\"port\":$FTP_PORT,\"user\":\"$USER_NAME\",\"password\":\"$PW\",\"path\":\"Books\"}" >/dev/null
grep -q 'allow plain FTP' "$T/body" && fail "FTP: the opt-in is not honoured" || ok "FTP: with the opt-in the form passes that check"
check FTPS "{\"name\":\"ftps\",\"provider\":\"ftp\",\"mode\":\"ftps-implicit\",\"host\":\"127.0.0.1\",\"port\":$FTP_PORT,\"user\":\"$USER_NAME\",\"password\":\"$PW\",\"path\":\"Books\"}" ftp

# --- SFTP: the fingerprint is shown first, then pinned; a changed key is refused
sf() { printf '{"name":"sftp","provider":"sftp","host":"127.0.0.1","port":%s,"user":"%s","password":"%s","path":"Books"%s}' "$SFTP_PORT" "$USER_NAME" "$PW" "$1"; }
web POST /integrations -d "$(sf '')" >/dev/null
expect "SFTP: save without a pinned key is 400" "$(code)" 400
expect "SFTP: the server's fingerprint is shown" "$(J 'd["hostKey"]' <"$T/body")" "$FP1"
check SFTP "$(sf ",\"hostKey\":\"$FP1\"")" sftp
sftp_up host2 "$FP2"
web POST "/integrations/$IID/test" -d "$(sf ",\"hostKey\":\"$FP1\"")" >/dev/null
# the refusal must be about the key, not a dead server: the message carries the new fingerprint
[ "$(J 'd["ok"]' <"$T/body")" = False ] && grep -qF "$FP2" "$T/body" && ok "SFTP: test refuses a changed host key" || fail "SFTP: changed key not refused as such $(cat "$T/body")"
expect "SFTP: the tablet gets 502 before sign-in" "$(tab GET "$IID/folders/root")" 502
web PUT "/integrations/$IID" -d "$(sf ",\"hostKey\":\"$FP1\"")" >/dev/null
expect "SFTP: save with the old pin is refused" "$(code)" 400
grep -qF "$FP2" "$T/body" && ok "SFTP: the refusal shows the new fingerprint" || fail "SFTP: refusal without the key $(cat "$T/body")"
web PUT "/integrations/$IID" -d "$(sf ",\"hostKey\":\"$FP2\"")" >/dev/null
expect "SFTP: the new fingerprint, sent explicitly, is pinned" "$(code)" 200
expect "SFTP: the tablet browses again" "$(tab GET "$IID/folders/root")" 200

# --- no secret in the log
grep -qF "$PW" "$T/server.log" && fail "password in the server log" || ok "no password in the log"
echo "all $pass checks passed"
