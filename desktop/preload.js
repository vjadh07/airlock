// Minimal, safe bridge. Exposes only two commands to the overlay page so its
// hide / quit buttons and the Escape key can drive the native window. The page
// feature-detects `window.airlockDesktop`, so it still works in a plain browser.

const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("airlockDesktop", {
  hide: () => ipcRenderer.send("airlock:hide"),
  quit: () => ipcRenderer.send("airlock:quit"),
});
