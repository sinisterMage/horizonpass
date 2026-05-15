// HorizonPass background service worker (MV3).
//
// Responsibilities:
//   - Own the single long-lived port to the native host
//     (com.horizonpass.host). Content scripts and the popup call
//     into here via chrome.runtime.sendMessage and we proxy to the host.
//   - Track unlock state in memory only — never localStorage, never
//     chrome.storage. Because the service worker can be terminated by
//     Chrome at any time, we accept that the user may need to re-unlock
//     on the next interaction. That's the correct security tradeoff.
//
// All native protocol framing (4-byte LE length + JSON) is handled by
// chrome.runtime.connectNativeNative; we only see JSON objects.

const HOST_NAME = "com.horizonpass.host";

/** Per-service-worker singleton port. Null when no host is attached. */
let hostPort = null;
/** Reflected state: did the most recent unlock succeed? Cleared on lock. */
let unlocked = false;
/** Pending request id → resolver. Used to multiplex calls over one port. */
const pending = new Map();
let nextId = 1;

function connectHost() {
  if (hostPort) return hostPort;
  try {
    hostPort = chrome.runtime.connectNative(HOST_NAME);
  } catch (e) {
    console.error("HorizonPass: connectNative failed", e);
    hostPort = null;
    return null;
  }
  hostPort.onMessage.addListener((msg) => {
    // The host doesn't echo our id — it responds in order. To keep the
    // protocol simple, we issue one request at a time and resolve the
    // oldest pending entry. callHost() enforces this serialization.
    const entry = pending.values().next();
    if (entry.done) return;
    const [id, resolve] = [pending.keys().next().value, entry.value];
    pending.delete(id);
    resolve(msg);
  });
  hostPort.onDisconnect.addListener(() => {
    const err = chrome.runtime.lastError;
    if (err) console.warn("HorizonPass: host disconnected:", err.message);
    hostPort = null;
    unlocked = false;
    for (const [id, resolve] of pending) {
      resolve({ ok: false, error: "host disconnected" });
      pending.delete(id);
    }
  });
  return hostPort;
}

/** Send one request, await one response. Serialized via a queue. */
let callQueue = Promise.resolve();
function callHost(req) {
  callQueue = callQueue.then(() => doCall(req));
  return callQueue;
}

function doCall(req) {
  return new Promise((resolve) => {
    const port = connectHost();
    if (!port) {
      resolve({ ok: false, error: "native host not configured" });
      return;
    }
    const id = nextId++;
    pending.set(id, resolve);
    try {
      port.postMessage(req);
    } catch (e) {
      pending.delete(id);
      resolve({ ok: false, error: String(e) });
    }
  });
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  // sendResponse must be invoked asynchronously; return true to keep the
  // channel open.
  (async () => {
    switch (msg?.op) {
      case "status":
        sendResponse({ ok: true, unlocked });
        break;
      case "unlock": {
        const r = await callHost({ op: "unlock", password: msg.password });
        unlocked = !!r.ok;
        sendResponse(r);
        break;
      }
      case "lookup": {
        if (!unlocked) {
          sendResponse({ ok: false, error: "locked" });
          break;
        }
        const r = await callHost({ op: "lookup", domain: msg.domain });
        sendResponse(r);
        break;
      }
      case "lock": {
        await callHost({ op: "lock" });
        unlocked = false;
        if (hostPort) {
          try { hostPort.disconnect(); } catch (_) {}
          hostPort = null;
        }
        sendResponse({ ok: true });
        break;
      }
      default:
        sendResponse({ ok: false, error: `unknown op: ${msg?.op}` });
    }
  })();
  return true;
});
