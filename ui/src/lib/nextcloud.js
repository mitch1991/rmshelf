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
  };
}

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
    mappings: f.mappings
      .filter((m) => m.remotePath.trim())
      .map((m) => ({ id: m.id, remotePath: m.remotePath.trim().replace(/^\/+/, ""), rmFolder: m.rmFolder })),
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
