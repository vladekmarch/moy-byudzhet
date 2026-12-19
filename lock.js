// budget.bin = salt (16 bytes) + PBKDF2 rounds (uint32) + iv (12 bytes) + AES-256-GCM(gzip(JSON)).
const form = document.getElementById("form");
const password = document.getElementById("password");
const submit = document.getElementById("submit");
const blocked = document.getElementById("blocked");
const code = document.getElementById("code");
const status = document.getElementById("status");

if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => undefined);

function say(text, isError = false) {
  status.textContent = text;
  status.className = isError ? "error" : "";
}

// The key is stored as a non-extractable CryptoKey: the password itself is never saved.
function keyStore(mode, action) {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open("budget-phone", 1);
    opening.onupgradeneeded = () => opening.result.createObjectStore("keys");
    opening.onerror = () => reject(opening.error);
    opening.onsuccess = () => {
      const transaction = opening.result.transaction("keys", mode);
      const request = action(transaction.objectStore("keys"));
      transaction.oncomplete = () => { opening.result.close(); resolve(request.result); };
      transaction.onerror = () => reject(transaction.error);
    };
  });
}

// Stops guessing on this device. Somebody who downloads budget.bin can skip this page,
// so against them the protection is the long random password, not this block.
const ATTEMPTS = 3;
const guard = {
  read() {
    try {
      return Number(JSON.parse(localStorage.getItem("budget-lock"))?.failures) || 0;
    } catch {
      return 0;
    }
  },
  write(failures) {
    try { localStorage.setItem("budget-lock", JSON.stringify({ failures })); } catch { /* private mode */ }
  },
  left() { return Math.max(0, ATTEMPTS - this.read()); },
};

// After the last attempt only the owner's unlock code gives new ones. The site holds its hash.
function showBlocked() {
  form.hidden = true;
  blocked.hidden = false;
  say("Вход закрыт: пароль три раза введён неверно. Напишите владельцу на email, он пришлёт код.", true);
}

async function unlock(event) {
  event.preventDefault();
  const response = await fetch("unlock.txt").catch(() => null);
  if (!response?.ok) return say("Нет связи. Проверьте интернет.", true);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(code.value.trim()));
  const hex = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  if (hex !== (await response.text()).trim()) return say("Код не подошёл.", true);
  guard.write(0);
  code.value = password.value = "";
  blocked.hidden = true;
  form.hidden = false;
  say("Вход снова открыт. Введите пароль.");
}

async function deriveKey(text, file) {
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(text), "PBKDF2", false, ["deriveKey"]);
  const iterations = new DataView(file).getUint32(16);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: new Uint8Array(file, 0, 16), iterations },
    material, { name: "AES-GCM", length: 256 }, false, ["decrypt"],
  );
}

async function decrypt(key, file) {
  const packed = await crypto.subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(file, 20, 12) }, key, new Uint8Array(file, 32));
  return new Response(new Blob([packed]).stream().pipeThrough(new DecompressionStream("gzip"))).json();
}

async function start(app) {
  globalThis.__BUDGET_DATA__ = app.data;
  const style = document.createElement("style");
  style.textContent = app.css;
  document.head.append(style);
  const url = URL.createObjectURL(new Blob([app.js], { type: "text/javascript" }));
  await import(url);
  URL.revokeObjectURL(url);
}

async function main() {
  const response = await fetch("budget.bin");
  if (!response.ok) throw new Error(`budget.bin: ${response.status}`);
  const file = await response.arrayBuffer();

  const saved = await keyStore("readonly", (keys) => keys.get("key")).catch(() => undefined);
  if (saved) {
    const app = await decrypt(saved, file).catch(() => null);
    if (app) return start(app);
  }

  blocked.addEventListener("submit", unlock);
  if (guard.left()) {
    form.hidden = false;
    say("");
  } else showBlocked();
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!guard.left()) return showBlocked();
    submit.disabled = true;
    say("Проверяю…");
    const key = await deriveKey(password.value.trim(), file);
    const app = await decrypt(key, file).catch(() => null);
    submit.disabled = false;
    if (!app) {
      guard.write(guard.read() + 1);
      if (!guard.left()) return showBlocked();
      say(`Пароль не подошёл. Осталось попыток: ${guard.left()}.`, true);
      password.select();
      return;
    }
    guard.write(0);
    await keyStore("readwrite", (keys) => keys.put(key, "key")).catch(() => undefined);
    start(app).catch(fail);
  });
}

function fail(error) {
  console.error(error);
  say("Не удалось открыть. Проверьте интернет и обновите страницу.", true);
}

main().catch(fail);
