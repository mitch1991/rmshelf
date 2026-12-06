import { describe, it, expect } from "vitest";
import { clearText, ncBody, ncForm, folderOptions, syncProblem, mappingProblem, statusLine, ago } from "./nextcloud";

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
      appPassword: "p", allowInsecureHttp: false, direction: "both", intervalMin: 15, debounceMin: 10, keepVersions: 0, mappings: [{ id: "m1", remotePath: "Books", rmFolder: "f-1" }] });
    expect(ncBody("x", { ...f, url: "http://c" }).allowInsecureHttp).toBe(true);
  });

  it("lists folders depth first", () => {
    const tree = [
      { id: "a", name: "A", isFolder: true, children: [{ id: "b", name: "B", isFolder: true }, { id: "d", name: "doc" }] },
      { id: "x", name: "x.pdf" },
    ];
    expect(folderOptions(tree).map((o) => [o.id, o.depth])).toEqual([["", 0], ["a", 1], ["b", 2]]);
  });

  it("checks sync settings like the server", () => {
    const f = ncForm(null);
    expect(syncProblem(f)).toBe("");
    expect(syncProblem({ ...f, intervalMin: "0" })).toMatch(/interval/);
    expect(syncProblem({ ...f, intervalMin: "1.5" })).toMatch(/interval/);
    expect(syncProblem({ ...f, debounceMin: "1441" })).toMatch(/delay/);
    expect(syncProblem({ ...f, keepVersions: "-1" })).toMatch(/1000/);
    expect(syncProblem({ ...f, keepVersions: "1000", debounceMin: "0" })).toBe("");
  });

  it("checks mappings", () => {
    const r = (remotePath, rmFolder = "") => ({ remotePath, rmFolder });
    expect(mappingProblem([r(" ")])).toMatch(/at least one/);
    expect(mappingProblem([r("Books")])).toBe("");
    expect(mappingProblem([r("/Books/"), r("Books", "a")])).toMatch(/once/);
    expect(mappingProblem([r("A", "x"), r("B")])).toMatch(/pick an rmshelf folder/);
    expect(mappingProblem([r("A", "x"), r("B", "y")])).toBe("");
  });

  it("words the status line", () => {
    const now = Date.parse("2026-01-01T12:00:00Z");
    expect(statusLine({ lastRun: null }, now)).toBe("Not synced yet");
    expect(statusLine({ lastRun: "2026-01-01T11:55:00Z", counts: { imported: 3, moved: 1, skipped: 9 } }, now)).toBe("3 imported · 1 moved · 5 min ago");
    expect(statusLine({ lastRun: "2026-01-01T09:00:00Z", counts: {} }, now)).toBe("Up to date · 3 h ago");
  });

  it("words elapsed time", () => {
    const now = Date.parse("2026-01-03T00:00:00Z");
    expect(ago("2026-01-03T00:00:00Z", now)).toBe("just now");
    expect(ago("2026-01-01T00:00:00Z", now)).toBe("2 d ago");
    expect(ago("2026-01-03T00:05:00Z", now)).toBe("just now");
    expect(ago(null, now)).toBe("never");
  });
});
