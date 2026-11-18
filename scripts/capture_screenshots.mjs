// Regenerate the README screenshots in docs/images/ with a locally installed Chromium-based
// browser (Edge or Chrome), driven over the DevTools protocol with Node's built-in WebSocket.
// Nothing is downloaded.
//
//   1. cd viewer && npm run build && npm run preview -- --port 4173 --host 127.0.0.1
//   2. python -m http.server 8765 --bind 127.0.0.1 --directory docs/images
//   3. node scripts/capture_screenshots.mjs [path-to-browser]
//
// Requires Node 22+ (global WebSocket).

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, "docs", "images");
const VIEWER = "http://127.0.0.1:4173";
const DOCS = "http://127.0.0.1:8765";
const PORT = 9333;

const CANDIDATES = [
  process.argv[2],
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
].filter(Boolean);

const SHOTS = [
  {
    name: "viewer-overview.png",
    url: `${VIEWER}/#demo`,
    width: 1360, height: 860,
    ready: "document.body.innerText.includes('Defenses')",
  },
  {
    name: "viewer-detail.png",
    url: `${VIEWER}/#demo`,
    width: 1360, height: 860,
    ready: "document.body.innerText.includes('Defenses')",
    steps: [
      "[...document.querySelectorAll('button')].find(b => b.textContent.trim().startsWith('Timeline')).click()",
      "[...document.querySelectorAll('[role=option]')].find(e => e.textContent.includes('cipher_init')).click()",
    ],
    after: "document.body.innerText.includes('Copy Base64')",
  },
  {
    name: "html-report.png",
    url: `${DOCS}/sample-report.html`,
    width: 1180, height: 1240,
    ready: "document.querySelector('.finding') !== null",
  },
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function cdpConnect() {
  for (let i = 0; i < 50; i++) {
    try {
      const pages = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
      const page = pages.find((p) => p.type === "page");
      if (page) return page.webSocketDebuggerUrl;
    } catch { /* browser still starting */ }
    await sleep(200);
  }
  throw new Error("browser did not expose a DevTools page");
}

function client(wsUrl) {
  const ws = new WebSocket(wsUrl);
  let id = 0;
  const pending = new Map();
  ws.onmessage = (msg) => {
    const data = JSON.parse(msg.data);
    if (data.id && pending.has(data.id)) {
      const { resolve: ok, reject } = pending.get(data.id);
      pending.delete(data.id);
      data.error ? reject(new Error(data.error.message)) : ok(data.result);
    }
  };
  const ready = new Promise((r) => (ws.onopen = r));
  const send = (method, params = {}) =>
    new Promise((ok, reject) => {
      const msgId = ++id;
      pending.set(msgId, { resolve: ok, reject });
      ws.send(JSON.stringify({ id: msgId, method, params }));
    });
  return { ready, send, close: () => ws.close() };
}

async function waitFor(send, expression, timeoutMs = 10000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const { result } = await send("Runtime.evaluate", { expression, returnByValue: true });
    if (result.value === true) return;
    await sleep(150);
  }
  throw new Error(`timed out waiting for: ${expression}`);
}

const browser = CANDIDATES.find((p) => existsSync(p));
if (!browser) throw new Error("no Chromium-based browser found; pass its path as an argument");

const profile = mkdtempSync(join(tmpdir(), "fs-shots-"));
const proc = spawn(browser, [
  "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
  `--remote-debugging-port=${PORT}`, `--user-data-dir=${profile}`, "about:blank",
], { stdio: "ignore" });

try {
  const cdp = client(await cdpConnect());
  await cdp.ready;
  const { send } = cdp;
  await send("Page.enable");
  await send("Runtime.enable");
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });

  for (const shot of SHOTS) {
    await send("Emulation.setDeviceMetricsOverride", {
      width: shot.width, height: shot.height, deviceScaleFactor: 2, mobile: false,
    });
    await send("Page.navigate", { url: "about:blank" });
    await send("Page.navigate", { url: shot.url });
    await waitFor(send, shot.ready);
    for (const step of shot.steps ?? []) {
      await send("Runtime.evaluate", { expression: step });
      await sleep(400);
    }
    if (shot.after) await waitFor(send, shot.after);
    await sleep(500);
    const { data } = await send("Page.captureScreenshot", { format: "png" });
    writeFileSync(join(OUT, shot.name), Buffer.from(data, "base64"));
    console.log(`wrote docs/images/${shot.name}`);
  }
  cdp.close();
} finally {
  proc.kill();
}
