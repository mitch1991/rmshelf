import { describe, it, expect } from "vitest";
import { clearText, keepsSecret } from "./url";

describe("url helpers", () => {
  it("flags clear-text http only", () => {
    expect(clearText(" HTTP://cloud.lan")).toBe(true);
    expect(clearText("https://cloud.example.com")).toBe(false);
    expect(clearText(undefined)).toBe(false);
  });

  it("keeps a saved secret only for the same url and user", () => {
    const saved = { url: "https://d", user: "a", secretSet: true };
    expect(keepsSecret(saved, { url: " https://d ", user: "a" })).toBe(true);
    expect(keepsSecret(saved, { url: "https://other", user: "a" })).toBe(false);
    expect(keepsSecret(saved, { url: "https://d", user: "b" })).toBe(false);
    expect(keepsSecret({ ...saved, secretSet: false }, { url: "https://d", user: "a" })).toBe(false);
    expect(keepsSecret(undefined, { url: "https://d", user: "a" })).toBe(false);
  });
});
