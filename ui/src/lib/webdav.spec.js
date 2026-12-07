import { describe, it, expect } from "vitest";
import { clearText } from "./nextcloud";
import { wdBody, wdForm } from "./webdav";

describe("webdav form", () => {
  it("never carries a saved password", () => {
    expect(wdForm({ url: "https://d", user: "a", path: "Books", secretSet: true }))
      .toEqual({ url: "https://d", user: "a", password: "", secretSet: true, path: "Books", allowInsecureHttp: false });
    expect(wdForm(undefined).secretSet).toBe(false);
  });

  it("builds the request body", () => {
    const f = { ...wdForm(null), url: " http://d.lan ", user: " a ", password: "p", path: " /Books/ ", allowInsecureHttp: true };
    expect(wdBody(" Dav ", f, clearText)).toEqual({ name: "Dav", provider: "webdav", url: "http://d.lan", user: "a",
      password: "p", path: "Books", allowInsecureHttp: true });
    expect(wdBody("x", { ...f, url: "https://d" }, clearText).allowInsecureHttp).toBe(false);
  });
});
