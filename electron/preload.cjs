'use strict'

const { contextBridge } = require('electron')

contextBridge.exposeInMainWorld('acdDesktop', Object.freeze({
  platform: process.platform,
  isElectron: true,
}))
