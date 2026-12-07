import React, { useEffect, useMemo, useRef, useState } from "react";
import Form from "react-bootstrap/Form";
import { Button, Modal } from "react-bootstrap";
import { LuCheck, LuInfo, LuPlus, LuAlertTriangle, LuX } from "react-icons/lu";
import s from "./settings.module.scss";
import apiService from "../../services/api.service";
import { useSWR } from "../../lib/swr";
import { SegmentedControl } from "../../components/ui";
import { clearText, keepsSecret } from "../../lib/url";
import { wdBody, wdForm } from "../../lib/webdav";
import { FTP_MODES, ftpBody, ftpForm, ftpKeepsSecret, ftpMode, ftpProblem } from "../../lib/ftp";
import { SFTP_AUTH, sftpBody, sftpForm, sftpKeepsPassphrase, sftpKeepsSecret, sftpProblem, sftpSaved } from "../../lib/sftp";
import { DIRECTIONS, folderOptions, mappingProblem, ncBody, ncForm, newRow, syncProblem } from "../../lib/nextcloud";

// Providers with a connection test; any other row (unknown to this build) has none.
const TESTABLE = new Set(["nextcloud", "webdav", "ftp", "sftp"]);
const SOON = ["Dropbox", "Messaging webhook", "ICS Calendar"];

// URL, clear-text warning, user and password: the same for every provider that signs in by URL.
// `secret` is the form key holding the password; `keeps` says whether a blank one keeps the saved one.
// Without `urlPlaceholder` the provider has its own address fields and only user and password show.
function CredentialFields({ f, set, saved, secret, passLabel, urlPlaceholder, passHint, keeps = keepsSecret, noPass }) {
  const lower = passLabel.toLowerCase();
  return (
    <>
      {urlPlaceholder && <>
      <Form.Label htmlFor="int-url">Server URL</Form.Label>
      <Form.Control id="int-url" type="url" placeholder={urlPlaceholder} value={f.url}
        onChange={(e) => set("url", e.target.value)} />
      {clearText(f.url) && (
        <>
          <div className={`${s.hint} ${s.warn}`} role="alert">
            <LuAlertTriangle size={14} aria-hidden="true" /> Clear-text http: the {lower} crosses the network
            unencrypted. It is only accepted for this machine or a private network unless you allow it.
          </div>
          <Form.Check id="int-insecure" label="Allow clear-text http to this server" checked={f.allowInsecureHttp}
            onChange={(e) => set("allowInsecureHttp", e.target.checked)} />
        </>
      )}
      </>}
      <Form.Label htmlFor="int-user">User name</Form.Label>
      <Form.Control id="int-user" value={f.user} onChange={(e) => set("user", e.target.value)} />
      {!noPass && <>
      <Form.Label htmlFor="int-pass">{passLabel}</Form.Label>
      <Form.Control id="int-pass" type="password" autoComplete="new-password" value={f[secret]}
        placeholder={keeps(saved, f) ? "Saved; leave empty to keep it" : saved?.secretSet ? `Enter the ${lower} again` : ""}
        aria-describedby={passHint ? "int-pass-hint" : undefined} onChange={(e) => set(secret, e.target.value)} />
      {passHint && <div id="int-pass-hint" className={s.hint}>{passHint}</div>}
      </>}
    </>
  );
}

// New (no `integration`) or edit: a directory on this server, a Nextcloud account, a WebDAV server an FTP/FTPS server or an SFTP server (docs/UI_API.md).
export default function IntegrationModal({ integration, onSave, onClose }) {
  const [name, setName] = useState(integration?.Name || "");
  const [provider, setProvider] = useState(integration?.Provider || "localfs");
  const [path, setPath] = useState(integration?.Path || "");
  const [nc, setNc] = useState(() => ncForm(integration?.Nextcloud));
  const [wd, setWd] = useState(() => wdForm(integration?.WebDAV));
  const [ftp, setFtp] = useState(() => ftpForm(integration?.FTP));
  const [sftp, setSftp] = useState(() => sftpForm(integration?.SFTP));
  const [seen, setSeen] = useState(""); // the host key the server showed in the last test or refused save
  const [root, setRoot] = useState("");
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [test, setTest] = useState(null); // null | "busy" | {ok, checks}
  const run = useRef(0); // bumped on every edit, so a test of an older form is dropped
  const { data: docs } = useSWR(provider === "nextcloud" ? "documents" : null);
  const folders = useMemo(() => folderOptions(docs?.Entries), [docs]);

  useEffect(() => {
    apiService.integrationroot()
      .then((d) => setRoot(d.root))
      .catch(() => setError({ info: true, text: "Only an admin can add or change a directory integration." }));
  }, []);

  const touched = () => { if (!error?.info) setError(null); setTest(null); run.current++; };
  const setField = (k, v) => { setNc((f) => ({ ...f, [k]: v })); touched(); };
  const setMap = (i, k, v) => setField("mappings", nc.mappings.map((m, j) => (j === i ? { ...m, [k]: v } : m)));
  const setWdField = (k, v) => { setWd((f) => ({ ...f, [k]: v })); touched(); };
  const setFtpField = (k, v) => { setFtp((f) => ({ ...f, [k]: v })); touched(); };
  // A new host or port is another server: its key must be confirmed again.
  const setSftpField = (k, v) => {
    setSftp((f) => ({ ...f, [k]: v, ...(k === "host" || k === "port" ? { hostKey: "" } : {}) }));
    if (k === "host" || k === "port") setSeen("");
    touched();
  };
  const body = () => {
    if (provider === "nextcloud") return ncBody(name, nc);
    if (provider === "webdav") return wdBody(name, wd);
    if (provider === "ftp") return ftpBody(name, ftp);
    if (provider === "sftp") return sftpBody(name, sftp);
    return { name: name.trim(), provider, path: path.trim() };
  };

  const problem = (saving) => (provider === "nextcloud" && (mappingProblem(nc.mappings) || syncProblem(nc)))
    || (provider === "ftp" && ftpProblem(ftp)) || (provider === "sftp" && sftpProblem(sftp, saving)) || null;

  async function handleSubmit(event) {
    event.preventDefault();
    if (!name.trim()) return setError({ text: "Name is required." });
    const bad = problem(true);
    if (bad) return setError({ text: bad });
    setBusy(true);
    try {
      if (integration) await apiService.updateintegration({ id: integration.ID, ...body() });
      else await apiService.createintegration(body());
      onSave();
    } catch (e) {
      if (e.hostKey) setSeen(e.hostKey);
      setError({ text: e.message || String(e), info: e.unavailable });
      setBusy(false);
    }
  }

  async function runTest() {
    const bad = problem();
    if (bad) return setError({ text: bad });
    const n = ++run.current;
    setTest("busy");
    try {
      const r = await apiService.testintegration(integration?.ID, body());
      if (n === run.current) { setTest(r); if (r.hostKey) setSeen(r.hostKey); }
    } catch (e) {
      if (n === run.current) { setTest(null); setError({ text: e.message || String(e) }); }
    }
  }

  return (
    <Form onSubmit={handleSubmit} autoComplete="off">
      <Modal.Header closeButton>
        <Modal.Title className={s.modalTitle}>{integration ? "Edit integration" : "New integration"}</Modal.Title>
      </Modal.Header>
      <Modal.Body className={s.form}>
        {error && (
          <div className={`${s.formError} ${error.info ? s.formInfo : ""}`} role="alert">
            {error.info && <LuInfo size={16} aria-hidden="true" />}{error.text}
          </div>
        )}

        <Form.Label htmlFor="int-name">Name</Form.Label>
        <Form.Control id="int-name" placeholder="Books" value={name} autoFocus
          onChange={(e) => { setName(e.target.value); touched(); }} />

        <Form.Label htmlFor="int-provider">Provider</Form.Label>
        <Form.Select id="int-provider" value={provider} disabled={!!integration}
          onChange={(e) => { setProvider(e.target.value); touched(); }}>
          <option value="localfs">Directory in file system</option>
          <option value="nextcloud">Nextcloud</option>
          <option value="webdav">WebDAV</option>
          <option value="ftp">FTP / FTPS</option>
          <option value="sftp">SFTP</option>
          {SOON.map((p) => <option key={p} disabled>{p} (coming soon)</option>)}
        </Form.Select>

        {provider === "localfs" ? (
          <>
            <Form.Label htmlFor="int-path">Folder</Form.Label>
            <Form.Control id="int-path" placeholder="Leave empty for the whole root" value={path}
              aria-describedby="int-path-hint" onChange={(e) => { setPath(e.target.value); touched(); }} />
            <div id="int-path-hint" className={s.hint}>
              {root ? <>Folders live under <code>{root}</code>. A new folder is created for you.</> : " "}
            </div>
          </>
        ) : provider === "webdav" ? (
          <>
            <CredentialFields f={wd} set={setWdField} saved={integration?.WebDAV} secret="password" passLabel="Password"
              urlPlaceholder="https://dav.example.com/files" />
            <Form.Label htmlFor="int-wd-path">Folder</Form.Label>
            <Form.Control id="int-wd-path" placeholder="Leave empty for the URL itself" value={wd.path}
              aria-describedby="int-wd-hint" onChange={(e) => setWdField("path", e.target.value)} />
            <div id="int-wd-hint" className={s.hint}>A folder under the URL. Tablets can browse, download and upload there; uploads never overwrite.</div>
          </>
        ) : provider === "ftp" ? (
          <>
            <Form.Label htmlFor="int-ftp-mode">Security</Form.Label>
            <Form.Select id="int-ftp-mode" value={ftp.mode} onChange={(e) => { setFtp((f) => ftpMode(f, e.target.value)); touched(); }}>
              {FTP_MODES.map((m) => <option key={m.value} value={m.value}>{m.label}</option>)}
            </Form.Select>
            {ftp.mode === "ftp" && (
              <>
                <div className={`${s.hint} ${s.warn}`} role="alert">
                  <LuAlertTriangle size={14} aria-hidden="true" /> Plain FTP: the password and every file cross the
                  network unencrypted. Use it only on a network you trust.
                </div>
                <Form.Check id="int-ftp-insecure" label="Allow plain FTP to this server" checked={ftp.allowInsecureFtp}
                  onChange={(e) => setFtpField("allowInsecureFtp", e.target.checked)} />
              </>
            )}
            <Form.Label htmlFor="int-ftp-host">Host</Form.Label>
            <Form.Control id="int-ftp-host" placeholder="ftp.example.com" value={ftp.host}
              onChange={(e) => setFtpField("host", e.target.value)} />
            <Form.Label htmlFor="int-ftp-port">Port</Form.Label>
            <Form.Control id="int-ftp-port" inputMode="numeric" placeholder="21" value={ftp.port}
              onChange={(e) => setFtpField("port", e.target.value)} />
            <CredentialFields f={ftp} set={setFtpField} saved={integration?.FTP} secret="password" passLabel="Password"
              keeps={ftpKeepsSecret} />
            <Form.Label htmlFor="int-ftp-path">Folder</Form.Label>
            <Form.Control id="int-ftp-path" placeholder="Leave empty for the login folder" value={ftp.path}
              aria-describedby="int-ftp-hint" onChange={(e) => setFtpField("path", e.target.value)} />
            <div id="int-ftp-hint" className={s.hint}>A folder under the login folder. Tablets can browse, download and upload there; uploads never overwrite.</div>
          </>
        ) : provider === "sftp" ? (
          <>
            <Form.Label htmlFor="int-sftp-host">Host</Form.Label>
            <Form.Control id="int-sftp-host" placeholder="sftp.example.com" value={sftp.host}
              onChange={(e) => setSftpField("host", e.target.value)} />
            <Form.Label htmlFor="int-sftp-port">Port</Form.Label>
            <Form.Control id="int-sftp-port" inputMode="numeric" placeholder="22" value={sftp.port}
              onChange={(e) => setSftpField("port", e.target.value)} />
            <Form.Label as="span" className={s.mapsLabel}>Sign in with</Form.Label>
            <SegmentedControl aria-label="Authentication" options={SFTP_AUTH} value={sftp.auth}
              onValueChange={(v) => setSftpField("auth", v)} />
            <CredentialFields f={sftp} set={setSftpField} saved={sftpSaved(integration?.SFTP, sftp)} secret="password"
              passLabel="Password" keeps={() => sftpKeepsSecret(integration?.SFTP, sftp)} noPass={sftp.auth === "key"} />
            {sftp.auth === "key" && (
              <>
                <Form.Label htmlFor="int-sftp-key">Private key</Form.Label>
                <Form.Control id="int-sftp-key" as="textarea" rows={5} spellCheck={false} autoComplete="off"
                  className={s.keyBox} value={sftp.privateKey} onChange={(e) => setSftpField("privateKey", e.target.value)}
                  placeholder={sftpKeepsSecret(integration?.SFTP, sftp) ? "Saved; leave empty to keep it" : "Paste the OpenSSH private key"} />
                <Form.Label htmlFor="int-sftp-pp">Passphrase (if the key has one)</Form.Label>
                <Form.Control id="int-sftp-pp" type="password" autoComplete="new-password" value={sftp.passphrase}
                  placeholder={sftpKeepsPassphrase(integration?.SFTP, sftp) ? "Saved; leave empty to keep it" : ""}
                  onChange={(e) => setSftpField("passphrase", e.target.value)} />
              </>
            )}
            <Form.Label htmlFor="int-sftp-path">Folder</Form.Label>
            <Form.Control id="int-sftp-path" placeholder="Leave empty for the login folder" value={sftp.path}
              aria-describedby="int-sftp-hint" onChange={(e) => setSftpField("path", e.target.value)} />
            <div id="int-sftp-hint" className={s.hint}>A folder under the login folder. Tablets can browse, download and upload there; uploads never overwrite.</div>
            {seen && seen !== sftp.hostKey && (
              <div className={`${s.hint} ${s.warn}`} role="alert">
                <LuAlertTriangle size={14} aria-hidden="true" /> The server's host key is <code>{seen}</code>.
                {sftp.hostKey ? <> It differs from the pinned <code>{sftp.hostKey}</code>: the server was reinstalled, or someone is
                  in between. Compare it with <code>ssh-keygen -lf</code> on the server's host key file.</> : <> Compare it with
                  <code> ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub</code> on the server; the key type it offers may not be ed25519.</>}
              </div>
            )}
            {seen && seen !== sftp.hostKey && sftp.hostKey && (
              <div className={s.hint}>
                <Button variant="outline-danger" size="sm" onClick={() => { setSftp((f) => ({ ...f, hostKey: seen })); touched(); }}>
                  Accept new key
                </Button>
              </div>
            )}
            {seen && (!sftp.hostKey || sftp.hostKey === seen) && (
              <Form.Check id="int-sftp-hk" label={<>I've checked this fingerprint <code>{seen}</code></>} checked={sftp.hostKey === seen}
                onChange={(e) => { setSftp((f) => ({ ...f, hostKey: e.target.checked ? seen : "" })); touched(); }} />
            )}
            {!seen && sftp.hostKey && <div className={s.hint}>Pinned host key: <code>{sftp.hostKey}</code></div>}
          </>
        ) : (
          <>
            <CredentialFields f={nc} set={setField} saved={integration?.Nextcloud} secret="appPassword" passLabel="App password"
              urlPlaceholder="https://cloud.example.com" passHint="Create one in Nextcloud under Settings → Security." />
            <Form.Label as="span" className={s.mapsLabel}>Folders</Form.Label>
            <div className={s.maps}>
              {nc.mappings.map((m, i) => (
                <div key={m.key} className={s.map}>
                  <Form.Control aria-label="Nextcloud folder" placeholder="Nextcloud folder, e.g. Books" value={m.remotePath}
                    onChange={(e) => setMap(i, "remotePath", e.target.value)} />
                  <Form.Select aria-label="rmshelf folder" value={m.rmFolder} onChange={(e) => setMap(i, "rmFolder", e.target.value)}>
                    {m.rmFolder && !folders.some((o) => o.id === m.rmFolder) && <option value={m.rmFolder}>{docs ? "Missing folder" : "Loading…"}</option>}
                    {folders.map((o) => <option key={o.id} value={o.id} disabled={!o.id && nc.mappings.length > 1}>{"\u00a0\u00a0".repeat(o.depth)}{o.label}</option>)}
                  </Form.Select>
                  <Button variant="link" aria-label="Remove folder" disabled={nc.mappings.length < 2}
                    onClick={() => setField("mappings", nc.mappings.filter((_, j) => j !== i))}><LuX size={16} /></Button>
                </div>
              ))}
              <Button variant="link" className={s.addMap}
                onClick={() => setField("mappings", [...nc.mappings, newRow({ rmFolder: folders[1]?.id || "" })])}>
                <LuPlus size={14} /> Add folder
              </Button>
            </div>
            <Form.Label as="span" className={s.mapsLabel}>Direction</Form.Label>
            <SegmentedControl aria-label="Sync direction" options={DIRECTIONS} value={nc.direction}
              onValueChange={(v) => setField("direction", v)} />
            <div className={s.syncNums}>
              {[["intervalMin", "Every (min)"], ["debounceMin", "Edit delay (min)"], ["keepVersions", "Keep versions"]].map(([k, l]) => (
                <label key={k}>{l}
                  <Form.Control inputMode="numeric" value={nc[k]} onChange={(e) => setField(k, e.target.value)} />
                </label>
              ))}
            </div>
            <div className={s.hint}>An edit on the tablet is sent once it stayed unchanged for the edit delay. 0 versions keeps all.</div>
          </>
        )}
        {test && test !== "busy" && (
          <ul className={s.checks} aria-label="Connection test">
            {test.checks.map((c) => (
              <li key={c.name} className={c.ok ? s.ok : s.fail}>
                {c.ok ? <LuCheck size={16} aria-label="passed" /> : <LuX size={16} aria-label="failed" />}
                <span><strong>{c.name}</strong> {c.message}</span>
              </li>
            ))}
          </ul>
        )}
      </Modal.Body>
      <Modal.Footer className={s.footer}>
        {TESTABLE.has(provider) && (
          <Button variant="outline-secondary" className={s.testBtn} onClick={runTest} disabled={test === "busy" || !root}
            aria-busy={test === "busy"}>{test === "busy" ? "Testing…" : "Test connection"}</Button>
        )}
        <Button variant="secondary" onClick={onClose}>Cancel</Button>
        <Button variant="primary" type="submit" disabled={busy || !root} aria-busy={busy}>
          {busy ? "Saving…" : "Save"}
        </Button>
      </Modal.Footer>
    </Form>
  );
}
