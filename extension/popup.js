// HorizonPass popup UI. Talks only to the background service worker.
//
// The master password lives in the password input for the duration of the
// click that submits it, then we overwrite the field. We never persist the
// password to chrome.storage / localStorage / sessionStorage.

const $ = (id) => document.getElementById(id);
const statusEl = $("status");

function setStatus(text, cls) {
  statusEl.className = `status ${cls || ""}`;
  statusEl.textContent = text;
}

async function refresh() {
  const r = await chrome.runtime.sendMessage({ op: "status" });
  if (r?.unlocked) {
    $("locked-ui").style.display = "none";
    $("unlocked-ui").style.display = "block";
    setStatus("", "");
  } else {
    $("locked-ui").style.display = "block";
    $("unlocked-ui").style.display = "none";
  }
}

$("unlock-btn").addEventListener("click", async () => {
  const pw = $("pw").value;
  if (!pw) {
    setStatus("Enter your master password.", "err");
    return;
  }
  setStatus("Deriving key (Argon2id)…", "");
  const r = await chrome.runtime.sendMessage({ op: "unlock", password: pw });
  // Overwrite the field's value so memory inspection sees zeros.
  $("pw").value = "\0".repeat(pw.length);
  $("pw").value = "";
  if (r?.ok) {
    await refresh();
  } else {
    setStatus(r?.error || "Unlock failed.", "err");
  }
});

$("pw").addEventListener("keydown", (e) => {
  if (e.key === "Enter") $("unlock-btn").click();
});

$("lock-btn").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ op: "lock" });
  await refresh();
});

refresh();
