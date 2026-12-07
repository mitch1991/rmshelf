import { describe, it, expect } from "vitest";
import { sftpBody, sftpForm, sftpKeepsPassphrase, sftpKeepsSecret, sftpProblem, sftpSaved } from "./sftp";

const saved = { host: "h", port: 22, user: "a", auth: "key", secretSet: true, passphraseSet: true, hostKey: "SHA256:x", keyEncrypted: true };

describe("sftp form", () => {
  it("never carries a saved secret, but the pinned host key", () => {
    expect(sftpForm(saved)).toEqual({ host: "h", port: "22", user: "a", auth: "key", password: "", privateKey: "",
      passphrase: "", path: "", hostKey: "SHA256:x" });
    expect(sftpForm(null)).toMatchObject({ port: "22", auth: "password", hostKey: "" });
  });

  it("sends only the chosen auth's secrets", () => {
    const f = { ...sftpForm(null), host: " h ", user: " a ", password: "p", privateKey: "K", passphrase: "x", path: "/Books/", hostKey: "SHA256:x" };
    expect(sftpBody(" S ", f)).toEqual({ name: "S", provider: "sftp", host: "h", port: 22, user: "a", auth: "password",
      password: "p", privateKey: "", passphrase: "", path: "Books", hostKey: "SHA256:x" });
    expect(sftpBody("S", { ...f, auth: "key" })).toMatchObject({ password: "", privateKey: "K", passphrase: "x" });
  });

  it("needs a valid port and a confirmed host key", () => {
    const f = { ...sftpForm(null), hostKey: "SHA256:x" };
    expect(sftpProblem(f)).toBeNull();
    expect(sftpProblem({ ...f, hostKey: "" })).toBeNull();
    expect(sftpProblem({ ...f, port: "70000" })).toMatch(/port/);
    expect(sftpProblem({ ...f, hostKey: "" }, true)).toMatch(/host key/);
  });

  it("promises to keep secrets only for the same server and auth", () => {
    const f = sftpForm(saved);
    expect(sftpKeepsSecret(saved, f)).toBe(true);
    expect(sftpKeepsPassphrase(saved, f)).toBe(true);
    expect(sftpKeepsSecret(saved, { ...f, user: "b" })).toBe(false);
    expect(sftpKeepsSecret(saved, { ...f, auth: "password" })).toBe(false);
    expect(sftpKeepsPassphrase(saved, { ...f, port: "2222" })).toBe(false);
    expect(sftpKeepsPassphrase(saved, { ...f, privateKey: "NEW" })).toBe(false);
    expect(sftpKeepsPassphrase(saved, { ...f, auth: "password" })).toBe(false);
    expect(sftpKeepsPassphrase({ ...saved, auth: "password" }, f)).toBe(false);
  });

  it("asks for a password again only when one was saved", () => {
    const s = { ...saved, privateKeySet: true, passwordSet: false };
    expect(sftpSaved(s, { auth: "password" }).secretSet).toBe(false);
    expect(sftpSaved(s, { auth: "key" }).secretSet).toBe(true);
    expect(sftpSaved(undefined, { auth: "key" })).toBeUndefined();
  });
});
