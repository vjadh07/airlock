// Sargeant Air: the Electron companion shell.
//
// This is intentionally thin. All the investigation logic and the character UI
// live in the Python backend (the /overlay page). This process just:
//   1. makes sure the backend is running (spawns uvicorn if it is not),
//   2. floats the /overlay page as a frameless, transparent, always-on-top
//      window that shows over everything including full-screen apps,
//   3. answers a global hotkey (Cmd/Ctrl+Shift+A) and a menu-bar tray to
//      summon or dismiss the companion.
//
// The window is hidden, never destroyed, so summoning is instant.

const { app, BrowserWindow, Tray, globalShortcut, ipcMain, nativeImage, screen } = require("electron");
const { spawn } = require("child_process");
const http = require("http");
const path = require("path");

const PORT = 8137;
const OVERLAY_URL = `http://127.0.0.1:${PORT}/overlay`;
const HOTKEY = "CommandOrControl+Shift+A";

let win = null;
let tray = null;
let backend = null;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function backendUp() {
  return new Promise((resolve) => {
    const req = http.get(`http://127.0.0.1:${PORT}/health`, (res) => {
      resolve(res.statusCode === 200);
      res.resume();
    });
    req.on("error", () => resolve(false));
    req.setTimeout(800, () => { req.destroy(); resolve(false); });
  });
}

// Start the backend if it is not already serving. In dev (`npm start`) the
// terminal's PATH is inherited, so `uv` is found.
async function ensureBackend() {
  if (await backendUp()) return true;
  const cwd = path.join(__dirname, "..", "backend");
  backend = spawn("uv", ["run", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", String(PORT)], {
    cwd,
    env: process.env,
  });
  backend.stdout.on("data", (d) => process.stdout.write(`[backend] ${d}`));
  backend.stderr.on("data", (d) => process.stdout.write(`[backend] ${d}`));
  backend.on("exit", (code) => console.log(`[backend] exited (${code})`));
  for (let i = 0; i < 60; i++) {
    if (await backendUp()) return true;
    await sleep(500);
  }
  return false;
}

function positionTopRight() {
  if (!win) return;
  const { workArea } = screen.getPrimaryDisplay();
  const b = win.getBounds();
  win.setBounds({
    x: workArea.x + workArea.width - b.width - 24,
    y: workArea.y + 24,
    width: b.width,
    height: b.height,
  });
}

function createWindow() {
  win = new BrowserWindow({
    width: 412,
    height: 588,
    frame: false,
    transparent: true,
    hasShadow: false,
    resizable: false,
    skipTaskbar: true,
    show: false,
    fullscreenable: false,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
    },
  });
  win.setAlwaysOnTop(true, "floating");
  win.setVisibleOnAllWorkspaces(true, { visibleOnFullScreen: true });
  win.loadURL(OVERLAY_URL);
}

function showWindow() {
  if (!win) return;
  positionTopRight();
  win.show();
  win.focus();
}

function toggleWindow() {
  if (!win) return;
  if (win.isVisible()) win.hide();
  else showWindow();
}

function createTray() {
  // On macOS a menu-bar title carries the icon, so an empty image plus a title
  // avoids shipping a PNG asset.
  tray = new Tray(nativeImage.createEmpty());
  tray.setTitle("\u{1F6E1}");
  tray.setToolTip("Sargeant Air");
  tray.on("click", toggleWindow);
  const { Menu } = require("electron");
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: "Show / hide Sargeant Air", accelerator: "Cmd+Shift+A", click: toggleWindow },
    { type: "separator" },
    { label: "Quit", click: () => app.quit() },
  ]));
}

ipcMain.on("airlock:hide", () => win && win.hide());
ipcMain.on("airlock:quit", () => app.quit());

app.whenReady().then(async () => {
  if (process.platform === "darwin" && app.dock) app.dock.hide();
  await ensureBackend();
  createWindow();
  createTray();
  globalShortcut.register(HOTKEY, toggleWindow);
  win.once("ready-to-show", showWindow); // greet the user once on first launch
});

// Tray app: closing the window must not quit; we only ever hide it.
app.on("window-all-closed", (e) => e.preventDefault && e.preventDefault());

app.on("will-quit", () => {
  globalShortcut.unregisterAll();
  if (backend) backend.kill();
});
