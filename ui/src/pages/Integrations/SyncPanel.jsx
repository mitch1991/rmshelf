import React, { useEffect, useState } from "react";
import { LuHistory, LuPause, LuPlay, LuRefreshCw } from "react-icons/lu";
import { Badge, Banner, Button, Dialog, Table, Tabs, TabsContent, tableMuted, toast } from "../../components/ui";
import { mutate as mutateKeys, useSWR } from "../../lib/swr";
import { ago, statusLine } from "../../lib/nextcloud";
import apiService from "../../services/api.service";
import s from "./settings.module.scss";

const TABS = [{ value: "conflicts", label: "Conflicts" }, { value: "history", label: "History" }];

// Status, Sync now and Pause/Resume of one Nextcloud integration (docs/UI_API.md, Nextcloud sync).
export default function SyncPanel({ id }) {
  const key = `integrations/${id}/sync`;
  const { data, error, mutate } = useSWR(key);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(false);
  const running = !!data?.running;

  // A run goes on in the background: look again until it ends.
  useEffect(() => {
    if (!running) return undefined;
    const t = setInterval(() => { if (!document.hidden) mutate(); }, 3000);
    // the run ended: an open Activity dialog and the list should not stay stale
    return () => { clearInterval(t); mutateKeys(`integrations/${id}`); };
  }, [running]); // eslint-disable-line react-hooks/exhaustive-deps

  async function act(action) {
    setBusy(true);
    try {
      await apiService.syncaction(id, action);
      await mutate();
    } catch (e) {
      toast.error(e?.message || "Could not change the sync. Try again.");
    } finally {
      setBusy(false);
    }
  }

  if (error) return <div className={s.syncRow}><span className={s.syncErr}>Could not load sync status.</span></div>;
  if (!data) return null;
  const { settings, mappings } = data;
  const off = settings.direction === "off";

  return (
    <div className={s.syncRow}>
      {mappings.some((m) => m.trashOk === false) && (
        <Banner variant="warning" title="Nextcloud trash bin is off">
          Deleted files cannot be restored there, so deletes from rmshelf wait until it is turned on.
        </Banner>
      )}
      {mappings.map((m) => (
        <div key={m.id} className={s.syncLine}>
          <strong>{m.remotePath || "All files"}</strong>
          <span>{running ? "Syncing…" : statusLine(m)}</span>
          {m.held > 0 && <Badge variant="warning">{m.held} held</Badge>}
          {m.lastError && <span className={s.syncErr}>{m.lastError}</span>}
        </div>
      ))}
      <div className={s.syncBar}>
        <Button size="sm" variant="secondary" busy={busy || running} disabled={off || settings.paused} onClick={() => act("now")}>
          <LuRefreshCw size={14} /> Sync now
        </Button>
        <Button size="sm" variant="ghost" busy={busy} onClick={() => act(settings.paused ? "resume" : "pause")}>
          {settings.paused ? <><LuPlay size={14} /> Resume</> : <><LuPause size={14} /> Pause</>}
        </Button>
        <Button size="sm" variant="ghost" onClick={() => setOpen(true)}><LuHistory size={14} /> Activity</Button>
        {settings.paused && <Badge variant="neutral">Paused</Badge>}
        {off && <Badge variant="neutral">Sync off</Badge>}
      </div>
      {open && <Activity id={id} onClose={() => setOpen(false)} />}
    </div>
  );
}

function Activity({ id, onClose }) {
  const [tab, setTab] = useState("conflicts");
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Sync activity" description="Items changed on both sides, and what each run did.">
      <Tabs tabs={TABS} value={tab} onValueChange={setTab} aria-label="Sync activity">
        <TabsContent value="conflicts" className={s.paneBody}><Conflicts id={id} /></TabsContent>
        <TabsContent value="history" className={s.paneBody}><History id={id} /></TabsContent>
      </Tabs>
    </Dialog>
  );
}

function Conflicts({ id }) {
  const key = `integrations/${id}/sync/conflicts`;
  const { data, error, mutate } = useSWR(key);
  async function dismiss(rowid) {
    try {
      await apiService.dismissconflict(id, rowid);
      mutate();
    } catch (e) {
      toast.error(e?.message || "Could not dismiss. Try again.");
    }
  }
  if (error) return <p className={s.syncErr}>Could not load conflicts.</p>;
  if (!data) return <p className={s.hint}>Loading…</p>;
  if (!data.length) return <p className={s.hint}>No conflicts. Items edited on both sides keep both versions.</p>;
  return (
    <Table>
      <thead><tr><th>Item</th><th>Last synced</th><th /></tr></thead>
      <tbody>
        {data.map((c) => (
          <tr key={c.rowid}>
            <td>{c.docName || c.path}</td>
            <td className={tableMuted}>{ago(c.lastSynced)}</td>
            <td><Button size="sm" variant="ghost" onClick={() => dismiss(c.rowid)}>Dismiss</Button></td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

function History({ id }) {
  const key = `integrations/${id}/sync/history`;
  const { data, error } = useSWR(key);
  // Once "Load more" is used, every page lives here (frozen), so a revalidated first page cannot shift it.
  const [pages, setPages] = useState(null); // null | {items, next}
  const [busy, setBusy] = useState(false);
  if (error) return <p className={s.syncErr}>Could not load history.</p>;
  if (!data) return <p className={s.hint}>Loading…</p>;
  const { items, next } = pages || data;

  async function loadMore() {
    setBusy(true);
    try {
      const p = await apiService.synchistory(id, next);
      setPages((cur) => {
        const base = cur || data;
        const seen = new Set(base.items.map((h) => h.id));
        return { items: [...base.items, ...p.items.filter((h) => !seen.has(h.id))], next: p.next };
      });
    } catch (e) {
      toast.error(e?.message || "Could not load more. Try again.");
    } finally {
      setBusy(false);
    }
  }

  if (!items.length) return <p className={s.hint}>Nothing yet. Each run lists what it did here.</p>;
  return (
    <>
      <Table>
        <thead><tr><th>When</th><th>Action</th><th>Item</th><th>Result</th></tr></thead>
        <tbody>
          {items.map((h) => (
            <tr key={h.id}>
              <td className={tableMuted}>{ago(h.at)}</td>
              <td>{h.action}</td>
              <td>{h.path || h.docId}</td>
              <td><Badge variant={h.result === "ok" ? "success" : "destructive"} title={h.detail || undefined}>{h.result}</Badge></td>
            </tr>
          ))}
        </tbody>
      </Table>
      {next != null && <Button variant="secondary" size="sm" busy={busy} onClick={loadMore}>Load more</Button>}
    </>
  );
}
