const { app, BrowserWindow, Tray, Menu, globalShortcut, nativeImage } = require("electron");
const { spawn } = require("child_process");
const fs = require("fs");
const https = require("https");
const os = require("os");
const path = require("path");

const SERVER_URL = process.env.SYRUS_SERVER_URL || "https://127.0.0.1:8443";
const DATA_DIR = process.env.SYRUS_DATA_DIR || path.join(os.homedir(), ".syrus", "server");
const REPO_ROOT = path.resolve(__dirname, "..");

let mainWindow = null;
let tray = null;
let serverProc = null;
let isQuitting = false;

function resolveSyrusBin() {
  const venvWin = path.join(REPO_ROOT, ".venv", "Scripts", "syrus.exe");
  const venvPosix = path.join(REPO_ROOT, ".venv", "bin", "syrus");
  if (fs.existsSync(venvWin)) return venvWin;
  if (fs.existsSync(venvPosix)) return venvPosix;
  return "syrus";
}

function checkHealth() {
  return new Promise((resolve) => {
    const req = https.get(`${SERVER_URL}/v1/health`, { rejectUnauthorized: false }, (res) => {
      resolve(res.statusCode === 200);
    });
    req.on("error", () => resolve(false));
    req.setTimeout(1000, () => {
      req.destroy();
      resolve(false);
    });
  });
}

async function ensureServer() {
  if (await checkHealth()) return;
  const bin = resolveSyrusBin();
  if (!fs.existsSync(path.join(DATA_DIR, "config.json"))) {
    await new Promise((resolve) => {
      const init = spawn(bin, ["init", "--data-dir", DATA_DIR], { stdio: "inherit" });
      init.on("exit", resolve);
    });
  }
  serverProc = spawn(bin, ["serve", "--data-dir", DATA_DIR], {
    stdio: "inherit",
    windowsHide: true,
  });
  for (let i = 0; i < 40; i++) {
    if (await checkHealth()) return;
    await new Promise((r) => setTimeout(r, 250));
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1320,
    height: 820,
    minWidth: 960,
    minHeight: 640,
    backgroundColor: "#04070d",
    title: "SYRUS-NET · Network Command",
    autoHideMenuBar: true,
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  mainWindow.loadURL(SERVER_URL);
  mainWindow.on("close", (e) => {
    if (!isQuitting) {
      e.preventDefault();
      mainWindow.hide();
    }
  });
}

function toggleWindow() {
  if (!mainWindow) return;
  if (mainWindow.isVisible()) {
    mainWindow.hide();
  } else {
    mainWindow.show();
    mainWindow.focus();
  }
}

function createTray() {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#070b14"/><path d="M16 4L7 13l9 5 9-5-9-9zm-9 15l9 9 9-9-9-5-9 5z" fill="none" stroke="#7dd3fc" stroke-width="2.2"/></svg>`;
  const icon = nativeImage.createFromDataURL(`data:image/svg+xml;base64,${Buffer.from(svg).toString("base64")}`);
  tray = new Tray(icon);
  tray.setToolTip("SYRUS-NET · Network Command (Ctrl+Shift+S)");
  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: "Show / Hide SYRUS-NET", click: toggleWindow },
      { type: "separator" },
      {
        label: "Quit SYRUS-NET",
        click: () => {
          isQuitting = true;
          app.quit();
        },
      },
    ])
  );
  tray.on("click", toggleWindow);
}

// Trust only the local control-plane self-signed CA on 127.0.0.1 / localhost.
app.on("certificate-error", (event, _webContents, url, _error, _certificate, callback) => {
  if (url.startsWith("https://127.0.0.1:") || url.startsWith("https://localhost:")) {
    event.preventDefault();
    callback(true);
  } else {
    callback(false);
  }
});

app.whenReady().then(async () => {
  await ensureServer();
  createWindow();
  createTray();
  globalShortcut.register("CommandOrControl+Shift+S", toggleWindow);
});

app.on("will-quit", () => {
  globalShortcut.unregisterAll();
  if (serverProc && !serverProc.killed) {
    serverProc.kill();
  }
});

