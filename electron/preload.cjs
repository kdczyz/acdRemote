'use strict'

const { contextBridge, ipcRenderer } = require('electron')

contextBridge.exposeInMainWorld('acdDesktop', Object.freeze({
  platform: process.platform,
  isElectron: true,
  getInfo: () => ipcRenderer.invoke('desktop:get-info'),
  setOpenAtLogin: (enabled) => ipcRenderer.invoke('desktop:set-open-at-login', Boolean(enabled)),
  completeOnboarding: (options) => ipcRenderer.invoke('desktop:complete-onboarding', options || {}),
  openDataDir: () => ipcRenderer.invoke('desktop:open-data-dir'),
  openLoginItemsSettings: () => ipcRenderer.invoke('desktop:open-login-items-settings'),
  onNavigate: (callback) => {
    const listener = (_event, page) => callback(page)
    ipcRenderer.on('desktop:navigate', listener)
    return () => ipcRenderer.removeListener('desktop:navigate', listener)
  },
  onStateChanged: (callback) => {
    const listener = () => callback()
    ipcRenderer.on('desktop:state-changed', listener)
    return () => ipcRenderer.removeListener('desktop:state-changed', listener)
  },
}))
