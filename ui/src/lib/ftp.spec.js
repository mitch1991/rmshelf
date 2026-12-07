import { describe, it, expect } from "vitest";
import { ftpBody, ftpForm, ftpKeepsSecret, ftpMode, ftpProblem } from "./ftp";

describe("ftp form", () => {
  it("prefills the port by mode and keeps a typed one", () => {
    expect(ftpForm(null)).toMatchObject({ mode: "ftps-explicit", port: "21", password: "" });
    expect(ftpForm({ mode: "ftps-implicit", port: 0 }).port).toBe("990");
    expect(ftpMode(ftpForm(null), "ftps-implicit").port).toBe("990");
    expect(ftpMode({ ...ftpForm(null), port: "2121" }, "ftps-implicit").port).toBe("2121");
  });

  it("drops the plain-FTP opt-in when leaving plain mode", () => {
    const plain = { ...ftpForm(null), mode: "ftp", allowInsecureFtp: true };
    expect(ftpMode(plain, "ftps-explicit").allowInsecureFtp).toBe(false);
    expect(ftpBody("n", { ...plain, mode: "ftps-explicit" }).allowInsecureFtp).toBe(false);
  });

  it("builds the request body", () => {
    const f = { ...ftpForm(null), host: " h ", user: " a ", password: "p", path: " /Books/ " };
    expect(ftpBody(" N ", f)).toEqual({ name: "N", provider: "ftp", host: "h", port: 21, mode: "ftps-explicit",
      user: "a", password: "p", path: "Books", allowInsecureFtp: false });
  });

  it("refuses a bad port and plain FTP without the opt-in", () => {
    const f = ftpForm(null);
    for (const port of ["abc", "21x", "0", "70000", "-1", "21.5"]) expect(ftpProblem({ ...f, port })).toMatch(/port/);
    expect(ftpProblem({ ...f, port: "" })).toBeNull();
    expect(ftpProblem({ ...f, mode: "ftp" })).toMatch(/plain FTP/);
    expect(ftpProblem({ ...f, mode: "ftp", allowInsecureFtp: true })).toBeNull();
  });

  it("keeps the saved password for the same server, treating port 0 as the default", () => {
    const saved = { host: "h", port: 0, user: "a", mode: "ftps-explicit", secretSet: true };
    const f = { ...ftpForm(saved), host: "h", user: "a" };
    expect(ftpKeepsSecret(saved, f)).toBe(true);
    expect(ftpKeepsSecret(saved, { ...f, port: "2121" })).toBe(false);
    expect(ftpKeepsSecret(saved, { ...f, mode: "ftp" })).toBe(false);
    expect(ftpKeepsSecret({ ...saved, secretSet: false }, f)).toBe(false);
  });
});
