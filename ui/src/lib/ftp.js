// FTP / FTPS integration form helpers (IntegrationModal); the server validates again.

export const FTP_MODES = [
  { value: "ftps-explicit", label: "FTPS, explicit (recommended)" },
  { value: "ftps-implicit", label: "FTPS, implicit" },
  { value: "ftp", label: "Plain FTP (no encryption)" },
];

export const defaultPort = (mode) => (mode === "ftps-implicit" ? 990 : 21);

// The port the server uses: a stored 0 or missing port means the mode's default.
export const effPort = (port, mode) => Number(port) || defaultPort(mode);

// A message for input the server would silently turn into a default, or null. Empty = the default.
export function ftpProblem(f) {
  const p = String(f.port).trim();
  if (p !== "" && !(/^\d+$/.test(p) && Number(p) >= 1 && Number(p) <= 65535)) return "The port must be a number from 1 to 65535.";
  if (f.mode === "ftp" && !f.allowInsecureFtp) return "Tick \"Allow plain FTP\" to use FTP without encryption, or pick FTPS.";
  return null;
}

// Saved config (`FTP` of an integration) → form state. The password is never sent back.
export function ftpForm(ftp) {
  const mode = ftp?.mode || "ftps-explicit";
  return {
    host: ftp?.host || "",
    port: String(ftp?.port || defaultPort(mode)),
    mode,
    user: ftp?.user || "",
    password: "",
    path: ftp?.path || "",
    allowInsecureFtp: !!ftp?.allowInsecureFtp,
  };
}

// Picking a mode moves the port along, unless the admin typed a custom one.
export const ftpMode = (f, mode) => ({
  ...f,
  mode,
  port: Number(f.port) === defaultPort(f.mode) ? String(defaultPort(mode)) : f.port,
  allowInsecureFtp: mode === "ftp" && f.allowInsecureFtp,
});

// Form state → request body. A blank password keeps the saved one; the opt-in only counts for plain FTP.
export function ftpBody(name, f) {
  return {
    name: name.trim(),
    provider: "ftp",
    host: f.host.trim(),
    port: Number(f.port) || 0, // 0 = the mode's default; ftpProblem rejects bad input first
    mode: f.mode,
    user: f.user.trim(),
    password: f.password,
    path: f.path.trim().replace(/^\/+|\/+$/g, ""),
    allowInsecureFtp: f.mode === "ftp" && f.allowInsecureFtp,
  };
}

// The server keeps a saved password only for the same host, port, user and TLS state (docs/UI_API.md).
export const ftpKeepsSecret = (saved, f) =>
  !!saved?.secretSet && f.host.trim() === saved.host && effPort(f.port, f.mode) === effPort(saved.port, saved.mode)
  && f.user.trim() === saved.user && (f.mode === "ftp") === (saved.mode === "ftp");
