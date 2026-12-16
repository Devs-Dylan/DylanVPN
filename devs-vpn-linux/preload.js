const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("devsVpn", {
  getInit: () => ipcRenderer.invoke("get-init"),
  hello: () => ipcRenderer.invoke("hello"),
  redeem: (code) => ipcRenderer.invoke("redeem", code),
  importFile: () => ipcRenderer.invoke("import-file"),
  connect: (cid) => ipcRenderer.invoke("connect", cid),
  disconnect: () => ipcRenderer.invoke("disconnect"),
  setProxyMode: (v) => ipcRenderer.invoke("set-proxy-mode", v),
  setAutoReconnect: (v) => ipcRenderer.invoke("set-auto-reconnect", v),
  deleteConfig: (cid) => ipcRenderer.invoke("delete-config", cid),
  pingServer: (cid) => ipcRenderer.invoke("ping-server", cid),
  getVpnIp: () => ipcRenderer.invoke("get-vpn-ip"),
  getPlans: () => ipcRenderer.invoke("get-plans"),
  getMyOrders: () => ipcRenderer.invoke("get-my-orders"),
  submitOrder: (p) => ipcRenderer.invoke("submit-order", p),
  openUrl: (u) => ipcRenderer.invoke("open-url", u),
  installUpdate: (u) => ipcRenderer.invoke("install-update", u),
  onState: (cb) => ipcRenderer.on("tunnel-state", (_e, d) => cb(d)),
  onLog: (cb) => ipcRenderer.on("tunnel-log", (_e, d) => cb(d)),
  onPanelStatus: (cb) => ipcRenderer.on("panel-status", (_e, d) => cb(d)),
  onSpeed: (cb) => ipcRenderer.on("speed-tick", (_e, d) => cb(d)),
});
