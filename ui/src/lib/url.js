// Helpers shared by the Nextcloud and WebDAV integration forms.

// The password would cross the network unencrypted.
export const clearText = (url) => /^\s*http:\/\//i.test(url || "");

// The server keeps a saved password only for the same URL and user (docs/UI_API.md), so the form
// only promises "keep it" then.
export const keepsSecret = (saved, f) =>
  !!saved?.secretSet && f.url.trim() === saved.url && f.user.trim() === saved.user;
