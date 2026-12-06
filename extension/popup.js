const api = typeof browser !== "undefined" ? browser : chrome;

function fillTopFrame(username, password) {
  const setVal = (el, val) => {
    const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
    if (proto && proto.set) proto.set.call(el, val);
    else el.value = val;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const pwInputs = Array.from(document.querySelectorAll('input[type="password"]'))
    .filter(el => el.offsetParent !== null && !el.disabled && !el.readOnly);
  if (pwInputs.length === 0) return false;
  const pw = pwInputs[0];
  const form = pw.form || document;
  const userCandidates = Array.from(form.querySelectorAll(
    'input[type="text"], input[type="email"], input:not([type])'
  )).filter(el => el.offsetParent !== null && !el.disabled && !el.readOnly);
  if (userCandidates.length > 0 && username) {
    setVal(userCandidates[0], username);
  }
  setVal(pw, password);
  // Never auto-submit.
  return true;
}

(async () => {
  const status = document.getElementById("status");
  const btn = document.getElementById("fetch");
  const list = document.getElementById("list");

  const tabs = await api.tabs.query({ active: true, currentWindow: true });
  const tab = tabs && tabs[0];
  let parsed;
  try {
    parsed = new URL(tab && tab.url ? tab.url : "");
  } catch {
    parsed = null;
  }

  if (!parsed || parsed.protocol !== "https:") {
    btn.disabled = true;
    status.className = "err";
    status.textContent = "PenVault only autofills on https:// pages.";
    return;
  }

  const domain = parsed.hostname;
  status.textContent = `Site: ${domain}`;

  btn.addEventListener("click", () => {
    btn.disabled = true;
    status.className = "status";
    status.textContent = "Waiting for Allow prompt in PenVault...";
    list.innerHTML = "";

    api.runtime.sendMessage({ action: "get_credentials", domain }, (resp) => {
      btn.disabled = false;
      if (!resp || !resp.ok) {
        status.className = "err";
        status.textContent = "Denied, locked, or PenVault not running.";
        return;
      }
      if (!resp.entries || resp.entries.length === 0) {
        status.className = "status";
        status.textContent = `No matching entries for ${domain}.`;
        return;
      }
      status.className = "status";
      status.textContent = "Click an entry to fill (top frame only):";
      for (const e of resp.entries) {
        const b = document.createElement("button");
        b.className = "item";
        const t = document.createElement("div");
        t.className = "title";
        t.textContent = e.title || domain;
        const u = document.createElement("div");
        u.className = "user";
        u.textContent = e.username || "(no username)";
        b.appendChild(t);
        b.appendChild(u);
        b.addEventListener("click", async () => {
          await api.scripting.executeScript({
            target: { tabId: tab.id, allFrames: false },
            func: fillTopFrame,
            args: [e.username, e.password]
          });
          window.close();
        });
        list.appendChild(b);
      }
    });
  });
})();
