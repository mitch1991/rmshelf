// Nextcloud integration form helpers (IntegrationModal); the server validates again.

// The app password would cross the network unencrypted.
export const clearText = (url) => /^\s*http:\/\//i.test(url || "");

// A mapping row; `key` is client-only, a stable React key that is never sent.
let seq = 0;
export const newRow = (m) => ({ id: "", remotePath: "", rmFolder: "", ...m, key: ++seq });

// Saved config (`Nextcloud` of an integration) → form state. The app password is never sent back.
export function ncForm(nc) {
  return {
    url: nc?.url || "",
    user: nc?.user || "",
    appPassword: "",
    secretSet: !!nc?.secretSet,
    allowInsecureHttp: !!nc?.allowInsecureHttp,
    mappings: nc?.mappings?.length ? nc.mappings.map(newRow) : [newRow()],
    direction: nc?.direction || "both",
    intervalMin: String(nc?.intervalMin ?? 15),
    debounceMin: String(nc?.debounceMin ?? 10),
    keepVersions: String(nc?.keepVersions ?? 0),
  };
}

// A Nextcloud folder as typed → no surrounding blanks or slashes; "" = not set.
export const normPath = (p) => (p || "").trim().replace(/^\/+|\/+$/g, "");

// Form state → request body; rows without a Nextcloud folder are left out. A blank app password
// keeps the saved one.
export function ncBody(name, f) {
  return {
    name: name.trim(),
    provider: "nextcloud",
    url: f.url.trim(),
    user: f.user.trim(),
    appPassword: f.appPassword,
    allowInsecureHttp: clearText(f.url) && f.allowInsecureHttp,
    direction: f.direction,
    intervalMin: Number(f.intervalMin),
    debounceMin: Number(f.debounceMin),
    keepVersions: Number(f.keepVersions),
    mappings: f.mappings
      .filter((m) => normPath(m.remotePath))
      .map((m) => ({ id: m.id, remotePath: normPath(m.remotePath), rmFolder: m.rmFolder })),
  };
}

// Document tree (`documents` Entries) → rmshelf folder choices, depth first, "All files" first.
export function folderOptions(entries) {
  const out = [{ id: "", label: "All files", depth: 0 }];
  const walk = (list, depth) =>
    (list || []).filter((e) => e.isFolder).forEach((e) => {
      out.push({ id: e.id, label: e.name, depth });
      walk(e.children, depth + 1);
    });
  walk(entries, 1);
  return out;
}

export const DIRECTIONS = [
  { value: "both", label: "Both ways" },
  { value: "nc_to_rm", label: "To rmshelf" },
  { value: "rm_to_nc", label: "To Nextcloud" },
  { value: "off", label: "Off" },
];

// Same bounds as the server (Settings::check); the first problem as text, or "".
export function syncProblem(f) {
  const whole = (v, lo, hi) => /^\d+$/.test(String(v).trim()) && Number(v) >= lo && Number(v) <= hi;
  if (!whole(f.intervalMin, 1, 1440)) return "The sync interval must be 1 to 1440 minutes.";
  if (!whole(f.debounceMin, 0, 1440)) return "The edit delay must be 0 to 1440 minutes.";
  if (!whole(f.keepVersions, 0, 1000)) return "Keep at most 1000 versions, or 0 for all.";
  return "";
}

// Mapping rows must name a Nextcloud folder once; no two rows may share one, and a whole-library
// mapping cannot sit beside another (the server refuses both).
export function mappingProblem(rows) {
  const used = rows.map((m) => normPath(m.remotePath)).filter(Boolean);
  if (!used.length) return "Add at least one Nextcloud folder.";
  if (new Set(used).size < used.length) return "Each Nextcloud folder can be mapped once.";
  if (used.length > 1 && rows.some((m) => normPath(m.remotePath) && !m.rmFolder)) return "With several folders, pick an rmshelf folder for each.";
  return "";
}

const COUNT_LABELS = [["imported", "imported"], ["exported", "exported"], ["moved", "moved"], ["trashed", "trashed"], ["failed", "failed"]];

// One mapping's last run as a line: "3 imported · 1 moved"; "Up to date" after a quiet run.
export function statusLine(m, now = Date.now()) {
  if (!m.lastRun) return "Not synced yet";
  const parts = COUNT_LABELS.filter(([k]) => m.counts?.[k] > 0).map(([k, l]) => `${m.counts[k]} ${l}`);
  return `${parts.join(" · ") || "Up to date"} · ${ago(m.lastRun, now)}`;
}

export function ago(iso, now = Date.now()) {
  const at = Date.parse(iso);
  if (Number.isNaN(at)) return "never";
  const min = Math.floor((now - at) / 6e4);
  if (min < 1) return "just now"; // also a little clock skew
  if (min < 60) return `${min} min ago`;
  if (min < 1440) return `${Math.floor(min / 60)} h ago`;
  return `${Math.floor(min / 1440)} d ago`;
}
