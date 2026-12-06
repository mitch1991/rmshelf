import { describe, it, expect } from "vitest";
import { clearText, ncBody, ncForm, folderOptions } from "./nextcloud";

describe("nextcloud form", () => {
  it("flags clear-text http only", () => {
    expect(clearText(" HTTP://cloud.lan")).toBe(true);
    expect(clearText("https://cloud.example.com")).toBe(false);
    expect(clearText(undefined)).toBe(false);
  });

  it("starts with one empty mapping and never a password", () => {
    const f = ncForm({ url: "https://c", user: "a", secretSet: true, mappings: [] });
    expect(f).toMatchObject({ appPassword: "", secretSet: true, mappings: [{ id: "", remotePath: "", rmFolder: "" }] });
    const two = ncForm({ mappings: [{ id: "a" }, { id: "b" }] }).mappings;
    expect(two[0].key).not.toBe(two[1].key);
  });

  it("builds the request body", () => {
    const f = { ...ncForm(null), url: " https://c ", user: " a ", appPassword: "p", allowInsecureHttp: true,
      mappings: [{ id: "m1", remotePath: " /Books ", rmFolder: "f-1" }, { id: "", remotePath: " ", rmFolder: "" }] };
    expect(ncBody(" Cloud ", f)).toEqual({ name: "Cloud", provider: "nextcloud", url: "https://c", user: "a",
      appPassword: "p", allowInsecureHttp: false, mappings: [{ id: "m1", remotePath: "Books", rmFolder: "f-1" }] });
    expect(ncBody("x", { ...f, url: "http://c" }).allowInsecureHttp).toBe(true);
  });

  it("lists folders depth first", () => {
    const tree = [
      { id: "a", name: "A", isFolder: true, children: [{ id: "b", name: "B", isFolder: true }, { id: "d", name: "doc" }] },
      { id: "x", name: "x.pdf" },
    ];
    expect(folderOptions(tree).map((o) => [o.id, o.depth])).toEqual([["", 0], ["a", 1], ["b", 2]]);
  });
});
