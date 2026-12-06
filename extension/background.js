const HOST_NAME = "com.penvault.host";
const api = typeof browser !== "undefined" ? browser : chrome;

api.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || msg.action !== "get_credentials") return false;
  if (typeof msg.domain !== "string" || !msg.domain) {
    sendResponse({ ok: false, entries: [] });
    return false;
  }
  api.runtime.sendNativeMessage(HOST_NAME, {
    action: "get_credentials",
    domain: msg.domain
  }, (resp) => {
    if (api.runtime.lastError || !resp) {
      sendResponse({ ok: false, entries: [] });
    } else {
      sendResponse(resp);
    }
  });
  return true;
});
