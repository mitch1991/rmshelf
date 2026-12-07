import constants from "../common/constants";
import { jwtDecode } from "jwt-decode";
import { clear as clearCache } from "../lib/swr";

class ApiServices {
  header() {
    return {
      "Content-Type": "application/json",
    };
  }
  checkLogin() {
    if (localStorage.getItem("currentUser")) {
      return fetch(`${constants.ROOT_URL}/`, {
        method: "HEAD",
      }).then(handleError);
    }
  }
  login(loginData) {
    return fetch(`${constants.ROOT_URL}/login`, {
      method: "POST",
      headers: this.header(),
      body: JSON.stringify(loginData),
    })
      .then(async (r) => {
        if (!r.ok) {
          const d = r.status === 401 ? await r.json().catch(() => null) : null;
          throw new Error(d?.error === "2fa_required" ? "2fa_required" : r.statusText);
        }
        return r.text();
      })
      .then((text) => {
        let user = jwtDecode(text);
        localStorage.setItem("currentUser", JSON.stringify(user));
        localStorage.setItem("authToken", text);
        return user;
      });
  }
  // 2FA: GET "" = status, POST "/setup" | "/enable" | "/disable". Rejects with the server's message.
  twofa(path = "", body) {
    return fetch(`${constants.ROOT_URL}/2fa${path}`, {
      method: path ? "POST" : "GET",
      headers: this.header(),
      body: body && JSON.stringify(body),
    }).then(jsonOrThrow);
  }
  // Admin > Storage: GET (no body), PUT (body), POST "/test" | "/migrate" | "/migration/cancel" (body),
  // GET "/migration" (no body). Rejects with the server's message (and `detail` when it sends one).
  storage(body, path = "") {
    return fetch(`${constants.ROOT_URL}/storage${path}`, {
      method: !body ? "GET" : path ? "POST" : "PUT",
      headers: this.header(),
      body: body && JSON.stringify(body),
    }).then(jsonOrThrow);
  }
  restart() {
    return fetch(`${constants.ROOT_URL}/restart`, { method: "POST" }).then(jsonOrThrow);
  }
  disableUser2fa(userid) {
    return fetch(`${constants.ROOT_URL}/users/${encodeURIComponent(userid)}/2fa`, { method: "DELETE" }).then(jsonOrThrow);
  }
  logout() {
    removeUser();
    fetch(`${constants.ROOT_URL}/logout`);
  }

  upload(parent, files) {
    const formData = new FormData();
    formData.append("parent", parent);
    files.forEach((f) => {
      // file extensions which are not lowecase break the upload

      // set the file extension to be lower case
      let sub = f.name.split(".")
      const ext = sub[sub.length - 1].toLowerCase()
      sub.pop()
      sub.push(ext)

      // copy file data to new (lowecase) file
      const newFile = new File([f], sub.join("."), {type: f.type});
      formData.append("file", newFile);
    });

    return fetch(`${constants.ROOT_URL}/documents/upload`, {
      method: "POST",
      body: formData,
    }).then(async (r) => {
      if (r.status === 409) {
        const body = await r.json();
        const err = new Error(body.error);
        err.status = 409;
        err.docId = body.docId;
        throw err;
      }
      if (!r.ok) {
        const body = await r.json();
        throw new Error(body.error || r.statusText);
      }
      return r.json();
    });
  }

  listPasscodeResets() {
    return fetch(`${constants.ROOT_URL}/passcode/resets`, {
      method: "GET",
      headers: this.header(),
    }).then((r) => {
      handleError(r);
      return r.json();
    });
  }
  approvePasscodeReset(uuid) {
    return fetch(`${constants.ROOT_URL}/passcode/resets/${uuid}/approve`, {
      method: "POST",
      headers: this.header(),
    }).then((r) => handleError(r));
  }
  dismissPasscodeReset(uuid) {
    return fetch(`${constants.ROOT_URL}/passcode/resets/${uuid}`, {
      method: "DELETE",
      headers: this.header(),
    }).then((r) => handleError(r));
  }

  resetPassword(resetPasswordForm) {
    return fetch(`${constants.ROOT_URL}/profile`, {
      method: "POST",
      headers: this.header(),
      body: JSON.stringify({
        ...resetPasswordForm,
      }),
    });
  }

  listDocument() {
    return fetch(`${constants.ROOT_URL}/documents`, {
      method: "GET",
      headers: this.header(),
    }).then((r) => {
      handleError(r);
      return r.json();
    });
  }
  // Rejects without a console error when the server has no stats endpoint; callers fall back.
  stats() {
    return fetch(`${constants.ROOT_URL}/stats`, { headers: this.header() }).then((r) => {
      if (!r.ok) throw new Error(r.status);
      return r.json();
    });
  }
  getCode() {
    return fetch(`${constants.ROOT_URL}/newcode`, {
      method: "GET",
      headers: this.header(),
    }).then((r) => {
      handleError(r);
      return r.json();
    });
  }

  deleteDocument(id) {
    return fetch(`${constants.ROOT_URL}/documents/${id}`, {
      method: "DELETE",
      headers: this.header(),
    }).then((r) => handleError(r));
  }
  download(id, exportType) {
    let url = `${constants.ROOT_URL}/documents/${id}`;
    if (exportType) url += `?type=${exportType}`;
    return fetch(url, {
      method: "GET",
    }).then((r) => {
      handleError(r);
      return r.blob();
    });
  }

  createFolder(data) {
    return fetch(`${constants.ROOT_URL}/folders`, {
      method: "POST",
      headers: this.header(),
      body: JSON.stringify(data),
    }).then((r) => {
      handleError(r);
      return r.json();
    });
  }
  updateuser(usr) {
    return fetch(`${constants.ROOT_URL}/users`, {
      method: "PUT",
      headers: this.header(),
      body: JSON.stringify(usr),
    }).then((r) => handleError(r));
  }
  createuser(usr) {
    return fetch(`${constants.ROOT_URL}/users`, {
      method: "POST",
      headers: this.header(),
      body: JSON.stringify(usr),
    }).then((r) => handleError(r));
  }
  deleteuser(userid) {
    return fetch(`${constants.ROOT_URL}/users/${userid}`, {
      method: "DELETE",
      headers: this.header(),
    }).then((r) => handleError(r));
  }

  listintegration() {
    return fetch(`${constants.ROOT_URL}/integrations`, {
      method: "GET",
      headers: this.header(),
    }).then((r) => {
      handleError(r);
      return r.json();
    });
  }
  updateintegration(integration) {
    return fetch(`${constants.ROOT_URL}/integrations/${integration.id}`, {
      method: "PUT",
      headers: this.header(),
      body: JSON.stringify(integration),
    }).then(integrationError);
  }
  integrationroot() {
    return fetch(`${constants.ROOT_URL}/integrations/root`, { headers: this.header() }).then(jsonOrThrow);
  }
  createintegration(integration) {
    return fetch(`${constants.ROOT_URL}/integrations`, {
      method: "POST",
      headers: this.header(),
      body: JSON.stringify(integration),
    }).then(integrationError);
  }
  // the form as it stands; `id` (saved integration) lets a blank app password mean the saved one
  testintegration(id, integration) {
    return fetch(`${constants.ROOT_URL}/integrations/${id ? `${id}/` : ""}test`, {
      method: "POST",
      headers: this.header(),
      body: JSON.stringify(integration),
    }).then(jsonOrThrow);
  }
  // action: "now" | "pause" | "resume"
  syncaction(id, action) {
    return fetch(`${constants.ROOT_URL}/integrations/${id}/sync/${action}`, { method: "POST", headers: this.header() }).then(jsonOrThrow);
  }
  dismissconflict(id, rowid) {
    return fetch(`${constants.ROOT_URL}/integrations/${id}/sync/conflicts/${rowid}/dismiss`, { method: "POST", headers: this.header() }).then(jsonOrThrow);
  }
  synchistory(id, before) {
    return fetch(`${constants.ROOT_URL}/integrations/${id}/sync/history?before=${encodeURIComponent(before)}`, { headers: this.header() }).then(jsonOrThrow);
  }
  deleteintegration(integrationid) {
    return fetch(`${constants.ROOT_URL}/integrations/${integrationid}`, {
      method: "DELETE",
      headers: this.header(),
    }).then(integrationError);
  }
}

// rmshelf answers 501 to integration writes (docs/UI_API.md): say so in plain words.
function integrationError(r) {
  if (r.status !== 501) return handleError(r);
  const e = new Error("This integration type is not available in rmshelf yet.");
  e.unavailable = true;
  throw e;
}

function removeUser(){
  clearCache();
  localStorage.removeItem("currentUser");
  localStorage.removeItem("authToken");
}
async function jsonOrThrow(r) {
  if (r.status === 401) return handleError(r);
  const d = await r.json().catch(() => null);
  if (!r.ok) throw Object.assign(new Error(d?.error || `Something went wrong (${r.status}). Try again.`), { detail: d?.detail, hostKey: d?.hostKey });
  return d;
}
function handleError(r) {
  if (!r.ok) {
    if (r.status === 401) {
      removeUser();
      window.location.reload(true);
      return
    }
    if (r.headers.get("Content-Type").startsWith("application/json")) {
      return r.json().then(d => {throw Object.assign(new Error(d.error), { hostKey: d.hostKey })});
    }
    if (r.status === 400) {
      return r.text().then(text => {throw new Error(text)})
    }
    return Promise.reject(r.status)
  }
}

const apiServices = new ApiServices()
export default apiServices
