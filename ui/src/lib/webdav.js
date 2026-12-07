// WebDAV integration form helpers (IntegrationModal); the server validates again.
import { clearText } from "./url";

// Saved config (`WebDAV` of an integration) → form state. The password is never sent back.
export function wdForm(wd) {
  return {
    url: wd?.url || "",
    user: wd?.user || "",
    password: "",
    secretSet: !!wd?.secretSet,
    path: wd?.path || "",
    allowInsecureHttp: !!wd?.allowInsecureHttp,
  };
}

// Form state → request body. A blank password keeps the saved one; `allowInsecureHttp` only
// counts for an http:// URL, so a stale tick never travels with an https one.
export function wdBody(name, f) {
  return {
    name: name.trim(),
    provider: "webdav",
    url: f.url.trim(),
    user: f.user.trim(),
    password: f.password,
    path: f.path.trim().replace(/^\/+|\/+$/g, ""),
    allowInsecureHttp: clearText(f.url) && f.allowInsecureHttp,
  };
}
