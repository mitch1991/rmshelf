// SFTP integration form helpers (IntegrationModal); the server validates again.

export const SFTP_AUTH = [
  { value: "password", label: "Password" },
  { value: "key", label: "Private key" },
];

// A message for input the server would reject or silently default, or null. Empty port = 22.
// The host key must be confirmed only to save: the test is how the admin gets to see it.
export function sftpProblem(f, saving) {
  const p = String(f.port).trim();
  if (p !== "" && !(/^\d+$/.test(p) && Number(p) >= 1 && Number(p) <= 65535)) return "The port must be a number from 1 to 65535.";
  if (saving && !f.hostKey) return "Test the connection and tick \"I've checked this fingerprint\" first: the server's host key must be confirmed.";
  return null;
}

// Saved config (`SFTP` of an integration) → form state. Secrets are never sent back; `hostKey` is the
// pinned fingerprint (public), so it travels with the form.
export function sftpForm(sftp) {
  return {
    host: sftp?.host || "",
    port: String(sftp?.port || 22),
    user: sftp?.user || "",
    auth: sftp?.auth === "key" ? "key" : "password",
    password: "",
    privateKey: "",
    passphrase: "",
    path: sftp?.path || "",
    hostKey: sftp?.hostKey || "",
  };
}

// Form state → request body. Only the chosen auth's secrets are sent; blank ones keep the saved ones.
export function sftpBody(name, f) {
  const key = f.auth === "key";
  return {
    name: name.trim(),
    provider: "sftp",
    host: f.host.trim(),
    port: Number(f.port) || 0, // 0 = 22; sftpProblem rejects bad input first
    user: f.user.trim(),
    auth: f.auth,
    password: key ? "" : f.password,
    privateKey: key ? f.privateKey : "",
    passphrase: key ? f.passphrase : "",
    path: f.path.trim().replace(/^\/+|\/+$/g, ""),
    hostKey: f.hostKey,
  };
}

// The server keeps saved secrets only for the same host, port and user (docs/UI_API.md).
const sameServer = (saved, f) =>
  f.host.trim() === saved.host && (Number(f.port) || 22) === (saved.port || 22) && f.user.trim() === saved.user;

export const sftpKeepsSecret = (saved, f) => !!saved?.secretSet && saved.auth === f.auth && sameServer(saved, f);

// `secretSet` covers the saved auth only; the placeholder asks for a password again only if one was saved.
export const sftpSaved = (saved, f) => saved && { ...saved, secretSet: f.auth === "key" ? saved.privateKeySet : saved.passwordSet };
// The saved passphrase belongs to the saved key: not with a pasted new key or another auth.
export const sftpKeepsPassphrase = (saved, f) =>
  !!saved?.passphraseSet && saved.auth === "key" && f.auth === "key" && !f.privateKey && sameServer(saved, f);
