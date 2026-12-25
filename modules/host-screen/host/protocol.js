/**
 * DSHV binary framing & capability helpers shared by HostScreenBridge and tests.
 * Layout: [4B "DSHV"][1B ver=1][1B msgType][2B flags LE][4B seq LE][4B payloadLen LE][payload]
 */

export const DSHV_MAGIC = Buffer.from('DSHV', 'ascii')
export const DSHV_VERSION = 1

export const MSG_TYPE = {
  VIDEO_FRAME: 0x01,
  CURSOR_SHAPE: 0x02,
  CURSOR_POS: 0x03,
  CTRL_JSON: 0x10,
}

export const CODEC_ID = {
  h264: 1,
  h265: 2,
  vp8: 3,
  vp9: 4,
}

export const CODEC_BY_ID = {
  1: 'h264',
  2: 'h265',
  3: 'vp8',
  4: 'vp9',
}

export function buildDshvPacket(msgType, flags = 0, seq = 0, payload = Buffer.alloc(0)) {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload)
  const out = Buffer.allocUnsafe(16 + body.length)
  DSHV_MAGIC.copy(out, 0)
  out[4] = DSHV_VERSION
  out[5] = msgType & 0xff
  out.writeUInt16LE(flags & 0xffff, 6)
  out.writeUInt32LE(seq >>> 0, 8)
  out.writeUInt32LE(body.length >>> 0, 12)
  if (body.length > 0) body.copy(out, 16)
  return out
}

export function buildCtrlJsonPacket(seq, obj) {
  const json = typeof obj === 'string' ? obj : JSON.stringify(obj)
  return buildDshvPacket(MSG_TYPE.CTRL_JSON, 0, seq, Buffer.from(json, 'utf8'))
}

export function parseDshvPacket(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 16) return null
  if (buf[0] !== 0x44 || buf[1] !== 0x53 || buf[2] !== 0x48 || buf[3] !== 0x56) return null
  const version = buf[4]
  const msgType = buf[5]
  const flags = buf.readUInt16LE(6)
  const seq = buf.readUInt32LE(8)
  const payloadLen = buf.readUInt32LE(12)
  if (buf.length < 16 + payloadLen) return null
  const payload = buf.subarray(16, 16 + payloadLen)
  return { version, msgType, flags, seq, payload }
}

export function isLoopbackRemoteAddress(addr) {
  if (!addr || typeof addr !== 'string') return false
  const norm = addr.trim().toLowerCase()
  return (
    norm === '127.0.0.1' ||
    norm === '::1' ||
    norm === '::ffff:127.0.0.1' ||
    norm === 'localhost'
  )
}
