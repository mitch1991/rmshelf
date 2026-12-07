import React, { act } from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { createRoot } from "react-dom/client";

vi.mock("../../lib/swr", () => ({ useSWR: () => ({ data: null }) }));
vi.mock("../../services/api.service", () => ({
  default: {
    integrationroot: vi.fn(() => Promise.resolve({ root: "/data/files" })),
    testintegration: vi.fn(() => Promise.resolve({ ok: true, checks: [{ name: "Sign in", ok: true, message: "ok" }] })),
    createintegration: vi.fn(() => Promise.resolve({})),
  },
}));

import apiService from "../../services/api.service";
import IntegrationModal from "./IntegrationModal";

globalThis.IS_REACT_ACT_ENVIRONMENT = true;

// React tracks the input value itself, so a plain `.value =` would not fire onChange.
function type(el, value) {
  const proto = el.tagName === "SELECT" ? HTMLSelectElement : HTMLInputElement;
  Object.getOwnPropertyDescriptor(proto.prototype, "value").set.call(el, value);
  el.dispatchEvent(new Event(el.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
}
const $ = (id) => document.getElementById(id);
const flush = () => act(async () => { await Promise.resolve(); });

let onSave;
beforeEach(async () => {
  vi.clearAllMocks();
  document.body.innerHTML = "<div id=r></div>";
  onSave = vi.fn();
  await act(async () => createRoot($("r")).render(<IntegrationModal onSave={onSave} onClose={() => {}} />));
  await flush();
  await act(async () => type($("int-provider"), "webdav"));
  await act(async () => { type($("int-name"), " Dav "); type($("int-url"), "http://d.lan"); type($("int-user"), "a"); type($("int-pass"), "p"); type($("int-wd-path"), "/Books/"); });
});

const click = (el) => act(async () => { el.dispatchEvent(new MouseEvent("click", { bubbles: true })); });
const button = (text) => [...document.querySelectorAll("button")].find((b) => b.textContent.includes(text));

describe("IntegrationModal (WebDAV)", () => {
  it("tests and saves the WebDAV request body", async () => {
    await click($("int-insecure"));
    await click(button("Test connection"));
    expect(apiService.testintegration).toHaveBeenCalledWith(undefined, { name: "Dav", provider: "webdav", url: "http://d.lan",
      user: "a", password: "p", path: "Books", allowInsecureHttp: true });
    expect(document.querySelector('[aria-label="Connection test"]').textContent).toContain("Sign in");
    await act(async () => { document.querySelector("form").dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })); });
    await flush();
    expect(apiService.createintegration).toHaveBeenCalledWith(expect.objectContaining({ provider: "webdav", password: "p" }));
  });

  it("drops a stale test result on any edit", async () => {
    await click(button("Test connection"));
    expect(document.querySelector('[aria-label="Connection test"]')).not.toBeNull();
    await act(async () => type($("int-user"), "b"));
    expect(document.querySelector('[aria-label="Connection test"]')).toBeNull();
  });
});

describe("IntegrationModal (FTP)", () => {
  beforeEach(async () => {
    await act(async () => type($("int-provider"), "ftp"));
    await act(async () => { type($("int-ftp-host"), "ftp.lan"); type($("int-user"), "a"); type($("int-pass"), "p"); });
  });

  it("defaults to explicit FTPS and moves the port with the mode", async () => {
    expect($("int-ftp-port").value).toBe("21");
    await act(async () => type($("int-ftp-mode"), "ftps-implicit"));
    expect($("int-ftp-port").value).toBe("990");
    await click(button("Test connection"));
    expect(apiService.testintegration).toHaveBeenCalledWith(undefined, expect.objectContaining({
      provider: "ftp", host: "ftp.lan", port: 990, mode: "ftps-implicit", password: "p", allowInsecureFtp: false }));
  });

  it("asks for the plain FTP opt-in only in plain mode", async () => {
    expect($("int-ftp-insecure")).toBeNull();
    await act(async () => type($("int-ftp-mode"), "ftp"));
    await click($("int-ftp-insecure"));
    await click(button("Test connection"));
    expect(apiService.testintegration).toHaveBeenCalledWith(undefined, expect.objectContaining({ mode: "ftp", allowInsecureFtp: true }));
  });
});

describe("IntegrationModal (FTP edit and checks)", () => {
  it("blocks plain FTP until the opt-in is ticked", async () => {
    await act(async () => type($("int-provider"), "ftp"));
    await act(async () => type($("int-ftp-mode"), "ftp"));
    await click(button("Test connection"));
    expect(apiService.testintegration).not.toHaveBeenCalled();
    expect(document.querySelector('[role="alert"]').textContent).toContain("Allow plain FTP");
  });

  it("promises to keep the saved password of an edited row with no stored port", async () => {
    document.body.innerHTML = "<div id=r></div>";
    const integration = { ID: "1", Name: "F", Provider: "ftp", FTP: { host: "h", port: 0, user: "a", mode: "ftps-explicit", secretSet: true } };
    await act(async () => createRoot($("r")).render(<IntegrationModal integration={integration} onSave={onSave} onClose={() => {}} />));
    await flush();
    expect($("int-pass").placeholder).toContain("leave empty");
  });
});

describe("IntegrationModal (SFTP host key)", () => {
  const FP = "SHA256:abc";
  it("needs the fingerprint confirmed before saving, then pins it", async () => {
    apiService.testintegration.mockResolvedValueOnce({ ok: false, hostKey: FP, checks: [{ name: "Host key", ok: false, message: "check it" }] });
    await act(async () => type($("int-provider"), "sftp"));
    await act(async () => { type($("int-name"), "S"); type($("int-sftp-host"), "h"); type($("int-user"), "a"); type($("int-pass"), "p"); });
    const submit = () => act(async () => { document.querySelector("form").dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })); });
    await submit();
    expect(apiService.createintegration).not.toHaveBeenCalled();
    await click(button("Test connection"));
    expect(document.body.textContent).toContain(FP);
    await click($("int-sftp-hk"));
    await click(button("Test connection"));
    expect(apiService.testintegration).toHaveBeenLastCalledWith(undefined, expect.objectContaining({ provider: "sftp", port: 22, auth: "password", hostKey: FP }));
    await submit();
    await flush();
    expect(apiService.createintegration).toHaveBeenCalledWith(expect.objectContaining({ provider: "sftp", password: "p", hostKey: FP }));
  });

  const fill = async () => {
    await act(async () => type($("int-provider"), "sftp"));
    await act(async () => { type($("int-name"), "S"); type($("int-sftp-host"), "h"); type($("int-user"), "a"); type($("int-pass"), "p"); });
  };
  const submit = () => act(async () => { document.querySelector("form").dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })); });

  it("shows both fingerprints on a changed key and pins it only after Accept new key", async () => {
    const NEW = "SHA256:new";
    apiService.testintegration.mockResolvedValueOnce({ ok: false, hostKey: FP, checks: [] });
    await fill();
    await click(button("Test connection"));
    await click($("int-sftp-hk"));
    apiService.testintegration.mockResolvedValueOnce({ ok: false, hostKey: NEW, checks: [] });
    await click(button("Test connection"));
    expect(document.body.textContent).toContain(FP);
    expect(document.body.textContent).toContain(NEW);
    await click(button("Test connection"));
    expect(apiService.testintegration).toHaveBeenLastCalledWith(undefined, expect.objectContaining({ hostKey: FP }));
    await click(button("Accept new key"));
    await click(button("Test connection"));
    expect(apiService.testintegration).toHaveBeenLastCalledWith(undefined, expect.objectContaining({ hostKey: NEW }));
  });

  it("shows the fingerprint of a refused save", async () => {
    apiService.createintegration.mockRejectedValueOnce(Object.assign(new Error("SFTP sign-in failed"), { hostKey: FP }));
    apiService.testintegration.mockResolvedValueOnce({ ok: false, hostKey: FP, checks: [] });
    await fill();
    await click(button("Test connection"));
    await click($("int-sftp-hk"));
    await act(async () => type($("int-user"), "b"));
    await submit();
    await flush();
    expect(document.body.textContent).toContain("SFTP sign-in failed");
    expect(document.body.textContent).toContain(FP);
  });

  it("drops the confirmed key when host or port changes", async () => {
    apiService.testintegration.mockResolvedValueOnce({ ok: false, hostKey: FP, checks: [] });
    await fill();
    await click(button("Test connection"));
    await click($("int-sftp-hk"));
    await act(async () => type($("int-sftp-port"), "2222"));
    await click(button("Test connection"));
    expect(apiService.testintegration).toHaveBeenLastCalledWith(undefined, expect.objectContaining({ port: 2222, hostKey: "" }));
    await submit();
    expect(apiService.createintegration).not.toHaveBeenCalled();
  });
});
