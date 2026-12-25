import AppKit
import ApplicationServices
import CommonCrypto
import CoreGraphics
import CoreMedia
import CoreVideo
import Foundation
import Network
@preconcurrency import ScreenCaptureKit
import VideoToolbox

/// Native macOS host-screen daemon speaking HTTP `/healthz` + RFC6455 WS + `DSHV` binary protocol:
/// - Initializes WindowServer / AppKit access cleanly + calls CGRequestScreenCaptureAccess when needed
/// - Auto-retries ScreenCaptureKit `SCStream` setup if Screen Recording permission is toggled live
/// - VideoToolbox hardware H.265 / H.264 zero-B-frame realtime encoding (even-aligned dimensions for YUV420)
/// - Separate cursor bitmap (`CURSOR_SHAPE`) & normalized coordinates (`CURSOR_POS`)
/// - `CGEvent` mouse / wheel / keyboard / Unicode text injection

enum CodecId: UInt8 {
    case h264 = 1
    case h265 = 2
    case vp8 = 3
    case vp9 = 4
}

enum MsgType: UInt8 {
    case videoFrame = 0x01
    case cursorShape = 0x02
    case cursorPos = 0x03
    case ctrlJson = 0x10
}

func logMsg(_ text: String) {
    let ts = ISO8601DateFormatter().string(from: Date())
    let line = "[\(ts)] \(text)\n"
    fputs(line, stderr)
    let logUrl = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Logs/dsh-hostscreen.log")
    if let data = line.data(using: .utf8) {
        if FileManager.default.fileExists(atPath: logUrl.path),
           let fh = try? FileHandle(forWritingTo: logUrl) {
            _ = try? fh.seekToEnd()
            try? fh.write(contentsOf: data)
            try? fh.close()
        } else {
            try? FileManager.default.createDirectory(at: logUrl.deletingLastPathComponent(), withIntermediateDirectories: true)
            try? data.write(to: logUrl)
        }
    }
}

func buildDshv(type: MsgType, flags: UInt16, seq: UInt32, payload: Data) -> Data {
    var out = Data(capacity: 16 + payload.count)
    out.append(contentsOf: [0x44, 0x53, 0x48, 0x56]) // "DSHV"
    out.append(1)
    out.append(type.rawValue)
    var f = flags.littleEndian
    var s = seq.littleEndian
    var l = UInt32(payload.count).littleEndian
    out.append(Data(bytes: &f, count: 2))
    out.append(Data(bytes: &s, count: 4))
    out.append(Data(bytes: &l, count: 4))
    out.append(payload)
    return out
}

func sha1Base64(_ input: String) -> String {
    let data = Data(input.utf8)
    var digest = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
    data.withUnsafeBytes { raw in
        _ = CC_SHA1(raw.baseAddress, CC_LONG(data.count), &digest)
    }
    return Data(digest).base64EncodedString()
}

func encodeWsFrame(opcode: UInt8, payload: Data) -> Data {
    var out = Data()
    out.append(0x80 | (opcode & 0x0f))
    let len = payload.count
    if len < 126 {
        out.append(UInt8(len))
    } else if len <= 0xffff {
        out.append(126)
        var n = UInt16(len).bigEndian
        out.append(Data(bytes: &n, count: 2))
    } else {
        out.append(127)
        var n = UInt64(len).bigEndian
        out.append(Data(bytes: &n, count: 8))
    }
    out.append(payload)
    return out
}

func annexB(from sampleBuffer: CMSampleBuffer, isH265: Bool) -> (Data, Bool) {
    var out = Data()
    let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[CFString: Any]]
    let notSync = attachments?.first?[kCMSampleAttachmentKey_NotSync] as? Bool ?? false
    let isKey = !notSync

    if isKey, let fmt = CMSampleBufferGetFormatDescription(sampleBuffer) {
        if isH265 {
            var count = 0
            CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                fmt, parameterSetIndex: 0, parameterSetPointerOut: nil, parameterSetSizeOut: nil,
                parameterSetCountOut: &count, nalUnitHeaderLengthOut: nil
            )
            for i in 0..<count {
                var ptr: UnsafePointer<UInt8>?
                var size = 0
                if CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                    fmt, parameterSetIndex: i, parameterSetPointerOut: &ptr, parameterSetSizeOut: &size,
                    parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil
                ) == noErr, let ptr {
                    out.append(contentsOf: [0, 0, 0, 1])
                    out.append(ptr, count: size)
                }
            }
        } else {
            var count = 0
            CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                fmt, parameterSetIndex: 0, parameterSetPointerOut: nil, parameterSetSizeOut: nil,
                parameterSetCountOut: &count, nalUnitHeaderLengthOut: nil
            )
            for i in 0..<count {
                var ptr: UnsafePointer<UInt8>?
                var size = 0
                if CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                    fmt, parameterSetIndex: i, parameterSetPointerOut: &ptr, parameterSetSizeOut: &size,
                    parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil
                ) == noErr, let ptr {
                    out.append(contentsOf: [0, 0, 0, 1])
                    out.append(ptr, count: size)
                }
            }
        }
    }

    guard let dataBuf = CMSampleBufferGetDataBuffer(sampleBuffer) else { return (out, isKey) }
    var length = 0
    var ptr: UnsafeMutablePointer<Int8>?
    CMBlockBufferGetDataPointer(dataBuf, atOffset: 0, lengthAtOffsetOut: nil, totalLengthOut: &length, dataPointerOut: &ptr)
    guard let rawPtr = ptr else { return (out, isKey) }

    var offset = 0
    while offset + 4 <= length {
        var naluLenBE: UInt32 = 0
        memcpy(&naluLenBE, rawPtr.advanced(by: offset), 4)
        let naluLen = Int(UInt32(bigEndian: naluLenBE))
        offset += 4
        if naluLen <= 0 || offset + naluLen > length { break }
        out.append(contentsOf: [0, 0, 0, 1])
        out.append(UnsafeRawPointer(rawPtr.advanced(by: offset)).assumingMemoryBound(to: UInt8.self), count: naluLen)
        offset += naluLen
    }
    return (out, isKey)
}

final class ClientConn: @unchecked Sendable {
    let id: ObjectIdentifier
    let nw: NWConnection
    var upgraded = false
    var buffer = Data()
    var codecs: [String] = ["h265_hw", "h264_hw", "h264_sw"]
    var sentCodecSwitch = false
    var paused = false

    init(_ nw: NWConnection) {
        self.id = ObjectIdentifier(nw)
        self.nw = nw
    }

    var inflightSends = 0

    @discardableResult
    func sendBinary(_ dshv: Data, dropIfBusy: Bool = false) -> Bool {
        guard upgraded else { return false }
        if dropIfBusy && inflightSends >= 2 { return false }
        let frame = encodeWsFrame(opcode: 0x02, payload: dshv)
        inflightSends += 1
        nw.send(content: frame, completion: .contentProcessed { [weak self] _ in
            self?.inflightSends = max(0, (self?.inflightSends ?? 1) - 1)
        })
        return true
    }

    func sendPong(_ payload: Data) {
        let frame = encodeWsFrame(opcode: 0x0A, payload: payload)
        nw.send(content: frame, completion: .contentProcessed { _ in })
    }

    func sendHttpAndClose(status: Int, statusText: String, contentType: String, body: String) {
        let bodyData = Data(body.utf8)
        let header = "HTTP/1.1 \(status) \(statusText)\r\nContent-Type: \(contentType)\r\nContent-Length: \(bodyData.count)\r\nConnection: close\r\n\r\n"
        var resp = Data(header.utf8)
        resp.append(bodyData)
        nw.send(content: resp, completion: .contentProcessed { [weak nw] _ in
            nw?.cancel()
        })
    }
}

final class MacHostScreenDaemon: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    private let port: UInt16
    private let token: String
    private let targetFps: Int
    private let source: String
    private var bitrateKbps: Int
    private var configuredBitrateKbps: Int
    private var lastBitrateRecoverMs: UInt64 = 0

    private var listener: NWListener?
    private var clients: [ObjectIdentifier: ClientConn] = [:]
    private let queue = DispatchQueue(label: "dsh.hostscreen.macos")
    private var stream: SCStream?
    private var vtSession: VTCompressionSession?
    private var seq: UInt32 = 1

    private var activeCodec: CodecId = .h265
    private var activeProfile: String = "h265_hw"
    private var degradedProfiles: Set<String> = []
    private var width: Int = 1710
    private var height: Int = 1106
    private var captureReady = false
    private var captureError: String = ""
    private var requestedTccOnce = false
    private var lastPixelBuffer: CVPixelBuffer?
    private var lastSamplePts: CMTime?
    private var lastCursorPoint = CGPoint(x: -1, y: -1)
    private var lastCursorHash: UInt64 = 0
    private var pendingForceKf = true
    private var keyframeRetryWork: DispatchWorkItem?
    private var syntheticTimer: DispatchSourceTimer?
    private var syntheticTick: UInt32 = 0
    private var syntheticCursorSent = false
    private let startUptimeNs = DispatchTime.now().uptimeNanoseconds
    /// SCDisplay.width/height 是像素尺寸；CGEvent 使用全局显示坐标（Retina 下是点）。
    /// 必须用 display.frame（或 CGDisplayBounds）换算，否则 Retina 上鼠标坐标会整体放大 2 倍。
    private var displayFrame: CGRect = CGDisplayBounds(CGMainDisplayID())
    private let eventSource = CGEventSource(stateID: .privateState)
    /// 当前按下的鼠标键。CGEvent 在按住状态下必须发送 *MouseDragged 事件，
    /// 否则只发 mouseMoved 时窗口拖拽不会跟手（表现为松手才移动）。
    private var pressedMouseButton: CGMouseButton?
    private var lastInjectedPoint: CGPoint?
    private var activeMouseEventNumber: Int64 = 1
    private var requestedAxOnce = false

    init(port: UInt16, token: String, fps: Int, bitrateKbps: Int, source: String = "") {
        self.port = port
        self.token = token
        self.targetFps = max(5, min(60, fps))
        self.source = source
        self.bitrateKbps = max(300, min(20000, bitrateKbps))
        self.configuredBitrateKbps = self.bitrateKbps
        super.init()
        if source == "synthetic" {
            self.width = 1280
            self.height = 720
        } else {
            let b = CGDisplayBounds(CGMainDisplayID())
            if b.width >= 2 && b.height >= 2 {
                self.width = max(2, Int(b.width) & ~1)
                self.height = max(2, Int(b.height) & ~1)
            }
        }
    }

    func start() throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw NSError(domain: "dsh-hostscreen", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid port \(port)"])
        }
        listener = try NWListener(using: params, on: nwPort)
        listener?.stateUpdateHandler = { [weak self] st in
            guard let self else { return }
            if case .ready = st {
                logMsg("macos-sck listening on 127.0.0.1:\(self.port) initialSize=\(self.width)x\(self.height)")
            } else if case .failed(let err) = st {
                logMsg("listener failed: \(err)")
                exit(3)
            }
        }
        listener?.newConnectionHandler = { [weak self] nw in
            self?.acceptConnection(nw)
        }
        listener?.start(queue: queue)
        if source == "synthetic" {
            startSyntheticCapture()
        } else {
            startCaptureWithRetry()
        }
    }

    private func startSyntheticCapture() {
        queue.async { [weak self] in
            guard let self else { return }
            self.captureReady = true
            self.captureError = ""
            self.setupEncoderSync(codec: self.activeCodec)
            self.sendCodecSwitch(to: nil)
            let timer = DispatchSource.makeTimerSource(queue: self.queue)
            let intervalMs = max(16, 1000 / max(1, self.targetFps))
            timer.schedule(deadline: .now(), repeating: .milliseconds(intervalMs))
            timer.setEventHandler { [weak self] in
                self?.emitSyntheticFrame()
            }
            self.syntheticTimer = timer
            timer.resume()
            logMsg("synthetic capture started \(self.width)x\(self.height) codec=\(self.activeProfile)")
        }
    }

    private func emitSyntheticFrame() {
        let hasClients = clients.values.contains { $0.upgraded && !$0.paused }
        syntheticTick &+= 1
        guard let pb = makeSyntheticPixelBuffer(tick: syntheticTick) else { return }
        lastPixelBuffer = pb
        if hasClients {
            sendSyntheticCursor(to: nil)
            guard let sess = vtSession else { return }
            let force = pendingForceKf
            pendingForceKf = false
            let props: CFDictionary? = force ? ([kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue] as CFDictionary) : nil
            VTCompressionSessionEncodeFrame(sess, imageBuffer: pb, presentationTimeStamp: nextMonotonicPts(), duration: .invalid, frameProperties: props, sourceFrameRefcon: nil, infoFlagsOut: nil)
        }
    }

    private func makeSyntheticPixelBuffer(tick: UInt32) -> CVPixelBuffer? {
        var pb: CVPixelBuffer?
        let attrs: [String: Any] = [kCVPixelBufferIOSurfacePropertiesKey as String: [:]]
        let status = CVPixelBufferCreate(
            kCFAllocatorDefault,
            width,
            height,
            kCVPixelFormatType_32BGRA,
            attrs as CFDictionary,
            &pb
        )
        guard status == kCVReturnSuccess, let pb else { return nil }
        CVPixelBufferLockBaseAddress(pb, [])
        defer { CVPixelBufferUnlockBaseAddress(pb, []) }
        guard let base = CVPixelBufferGetBaseAddress(pb) else { return nil }
        let stride = CVPixelBufferGetBytesPerRow(pb)
        let bx = Int((tick * 17) % UInt32(max(1, width - 120)))
        let by = Int((tick * 11) % UInt32(max(1, height - 80)))
        for y in 0..<height {
            let row = base.advanced(by: y * stride).assumingMemoryBound(to: UInt8.self)
            for x in 0..<width {
                let inBox = x >= bx && x < bx + 120 && y >= by && y < by + 80
                let i = x * 4
                row[i + 0] = inBox ? 64 : UInt8((x * 255) / max(1, width))
                row[i + 1] = inBox ? 160 : UInt8((y * 255) / max(1, height))
                row[i + 2] = inBox ? 245 : UInt8((tick * 13) & 0xff)
                row[i + 3] = 255
            }
        }
        return pb
    }

    private func sendSyntheticCursor(to target: ClientConn?) {
        let nx = Float(0.5)
        let ny = Float(0.5)
        var body = Data(count: 13)
        var xBits = nx.bitPattern.littleEndian
        var yBits = ny.bitPattern.littleEndian
        var cseq = nextSeq().littleEndian
        body.replaceSubrange(0..<4, with: Data(bytes: &xBits, count: 4))
        body.replaceSubrange(4..<8, with: Data(bytes: &yBits, count: 4))
        body.replaceSubrange(8..<12, with: Data(bytes: &cseq, count: 4))
        body[12] = 1
        let posPkt = buildDshv(type: .cursorPos, flags: 0, seq: nextSeq(), payload: body)
        if let target { target.sendBinary(posPkt) } else { broadcast(posPkt) }

        if syntheticCursorSent && target == nil { return }
        syntheticCursorSent = true
        var rgba = Data(count: 16 * 16 * 4)
        rgba.withUnsafeMutableBytes { ptr in
            guard let base = ptr.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            for i in 0..<(16 * 16) {
                base[i * 4 + 0] = 255
                base[i * 4 + 1] = 255
                base[i * 4 + 2] = 255
                base[i * 4 + 3] = 255
            }
        }
        let shapePkt = buildDshv(
            type: .cursorShape,
            flags: 0,
            seq: nextSeq(),
            payload: pktBodyFix(h: 0x123456789abcdef0, w: 16, ht: 16, hx: 1, hy: 1, rgba: rgba)
        )
        if let target { target.sendBinary(shapePkt) } else { broadcast(shapePkt) }
    }

    private func startCaptureWithRetry() {
        Task {
            while true {
                let ok = await self.setupCaptureAttempt()
                if ok { return }
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    private func acceptConnection(_ nw: NWConnection) {
        let cli = ClientConn(nw)
        clients[cli.id] = cli
        nw.stateUpdateHandler = { [weak self] st in
            guard let self else { return }
            switch st {
            case .cancelled, .failed:
                self.clients.removeValue(forKey: cli.id)
            default:
                break
            }
        }
        nw.start(queue: queue)
        readRawLoop(cli)
    }

    private func readRawLoop(_ cli: ClientConn) {
        cli.nw.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, err in
            guard let self else { return }
            if let data, !data.isEmpty {
                cli.buffer.append(data)
                if !cli.upgraded {
                    self.tryProcessHttp(cli)
                }
                if cli.upgraded {
                    self.drainWsFrames(cli)
                }
            }
            if isComplete || err != nil {
                self.clients.removeValue(forKey: cli.id)
                cli.nw.cancel()
                return
            }
            self.readRawLoop(cli)
        }
    }

    private func tryProcessHttp(_ cli: ClientConn) {
        guard let sepRange = cli.buffer.range(of: Data("\r\n\r\n".utf8)) else { return }
        let headerData = cli.buffer.subdata(in: 0..<sepRange.lowerBound)
        cli.buffer.removeSubrange(0..<sepRange.upperBound)
        guard let headerStr = String(data: headerData, encoding: .utf8) else {
            cli.nw.cancel()
            return
        }
        let lines = headerStr.components(separatedBy: "\r\n")
        let reqLine = lines.first ?? ""
        let parts = reqLine.split(separator: " ")
        let target = parts.count >= 2 ? String(parts[1]) : "/"
        let pathOnly = target.components(separatedBy: "?").first ?? target

        if pathOnly == "/healthz" {
            let wsClients = clients.values.filter { $0.upgraded }.count
            let obj: [String: Any] = [
                "ok": true,
                "backend": source == "synthetic" ? "synthetic" : "macos-sck",
                "width": width,
                "height": height,
                "activeCodec": activeProfile,
                "captureReady": captureReady,
                "axTrusted": AXIsProcessTrusted(),
                "captureError": captureError,
                "clients": wsClients,
            ]
            let json = (try? String(data: JSONSerialization.data(withJSONObject: obj), encoding: .utf8)) ?? "{\"ok\":true}"
            cli.sendHttpAndClose(status: 200, statusText: "OK", contentType: "application/json", body: json)
            clients.removeValue(forKey: cli.id)
            return
        }

        if pathOnly == "/ws" {
            if !token.isEmpty {
                let query = target.components(separatedBy: "?").dropFirst().joined(separator: "?")
                let gotToken = extractQueryParam(query, name: "token")
                if gotToken != token {
                    cli.sendHttpAndClose(status: 401, statusText: "Unauthorized", contentType: "text/plain", body: "Unauthorized")
                    clients.removeValue(forKey: cli.id)
                    return
                }
            }
            var secKey = ""
            for line in lines.dropFirst() {
                if let colon = line.firstIndex(of: ":") {
                    let k = line[..<colon].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if k == "sec-websocket-key" {
                        secKey = line[line.index(after: colon)...].trimmingCharacters(in: .whitespacesAndNewlines)
                        break
                    }
                }
            }
            guard !secKey.isEmpty else {
                cli.sendHttpAndClose(status: 400, statusText: "Bad Request", contentType: "text/plain", body: "Missing Sec-WebSocket-Key")
                clients.removeValue(forKey: cli.id)
                return
            }
            let accept = sha1Base64(secKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
            let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: \(accept)\r\n\r\n"
            cli.upgraded = true
            cli.nw.send(content: Data(resp.utf8), completion: .contentProcessed { _ in })
            if source == "synthetic" {
                sendSyntheticCursor(to: cli)
            } else {
                sendCursorNow(to: cli)
            }
            if !captureError.isEmpty {
                sendCaptureError(captureError, to: cli)
            }
            return
        }

        cli.sendHttpAndClose(status: 404, statusText: "Not Found", contentType: "text/plain", body: "Not Found")
        clients.removeValue(forKey: cli.id)
    }

    private func extractQueryParam(_ query: String, name: String) -> String {
        for pair in query.split(separator: "&") {
            let kv = pair.split(separator: "=", maxSplits: 1)
            if kv.count == 2 && String(kv[0]) == name {
                return String(kv[1]).removingPercentEncoding ?? String(kv[1])
            }
        }
        return ""
    }

    private func drainWsFrames(_ cli: ClientConn) {
        while true {
            guard cli.buffer.count >= 2 else { return }
            let b0 = cli.buffer[0]
            let b1 = cli.buffer[1]
            let opcode = b0 & 0x0f
            let masked = (b1 & 0x80) != 0
            var payloadLen = UInt64(b1 & 0x7f)
            var idx = 2
            if payloadLen == 126 {
                guard cli.buffer.count >= idx + 2 else { return }
                payloadLen = UInt64(cli.buffer[idx]) << 8 | UInt64(cli.buffer[idx + 1])
                idx += 2
            } else if payloadLen == 127 {
                guard cli.buffer.count >= idx + 8 else { return }
                payloadLen = 0
                for j in 0..<8 { payloadLen = (payloadLen << 8) | UInt64(cli.buffer[idx + j]) }
                idx += 8
            }
            let maskLen = masked ? 4 : 0
            let totalNeeded = idx + maskLen + Int(payloadLen)
            guard cli.buffer.count >= totalNeeded else { return }

            var maskKey = [UInt8](repeating: 0, count: 4)
            if masked {
                for j in 0..<4 { maskKey[j] = cli.buffer[idx + j] }
                idx += 4
            }
            var payload = Data(cli.buffer.subdata(in: idx..<(idx + Int(payloadLen))))
            cli.buffer.removeSubrange(0..<totalNeeded)

            if masked && !payload.isEmpty {
                for i in 0..<payload.count {
                    payload[i] ^= maskKey[i & 3]
                }
            }

            if opcode == 0x08 {
                clients.removeValue(forKey: cli.id)
                cli.nw.cancel()
                return
            } else if opcode == 0x09 {
                cli.sendPong(payload)
            } else if opcode == 0x01 || opcode == 0x02 {
                handleControlPayload(payload, from: cli)
            }
        }
    }

    private func pickBestProfile() -> String {
        let supported = ["h265_hw", "h264_hw", "h264_sw"]
        let connected = clients.values.filter { $0.upgraded }
        for cand in supported {
            if degradedProfiles.contains(cand) { continue }
            if connected.isEmpty { return cand }
            let allAccept = connected.allSatisfy { cli in
                cli.codecs.contains(cand) || (cand == "h264_hw" && cli.codecs.contains("h264_sw"))
            }
            if allAccept { return cand }
        }
        return "h264_hw"
    }

    private func handleControlPayload(_ data: Data, from cli: ClientConn) {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let type = obj["type"] as? String else { return }

        if type == "hello" {
            if let caps = obj["codecs"] as? [String], !caps.isEmpty {
                cli.codecs = caps
            }
            cli.sentCodecSwitch = false
            let ack: [String: Any] = [
                "type": "hello_ack",
                "width": width,
                "height": height,
                "fps": targetFps,
                "backend": source == "synthetic" ? "synthetic" : "macos-sck",
            ]
            if let jd = try? JSONSerialization.data(withJSONObject: ack) {
                cli.sendBinary(buildDshv(type: .ctrlJson, flags: 0, seq: nextSeq(), payload: jd))
            }
            let target = pickBestProfile()
            if target != activeProfile || vtSession == nil {
                applyProfile(target)
            } else {
                sendCodecSwitch(to: cli)
                cli.sentCodecSwitch = true
            }
            if !captureError.isEmpty {
                sendCaptureError(captureError, to: cli)
            }
            forceKeyframeNow()
        } else if type == "request_keyframe" {
            forceKeyframeNow()
        } else if type == "set_bitrate" {
            let kbps = max(500, min(20000, Int(obj["kbps"] as? Double ?? Double(obj["kbps"] as? Int ?? bitrateKbps))))
            bitrateKbps = kbps
            configuredBitrateKbps = kbps
            applyLiveBitrate()
        } else if type == "stream_pause" {
            let p = obj["paused"] as? Bool ?? false
            cli.paused = p
            if !p { forceKeyframeNow() }
        } else if type == "decode_error" {
            if let bad = obj["codec"] as? String, !bad.isEmpty {
                degradedProfiles.insert(bad)
            }
            let next = pickBestProfile()
            if next != activeProfile {
                applyProfile(next)
            }
            forceKeyframeNow()
        } else if type == "force_codec", let req = obj["profile"] as? String, !req.isEmpty {
            applyProfile(req)
            forceKeyframeNow()
        } else if type == "reset_breaker" {
            degradedProfiles.removeAll()
            applyProfile(pickBestProfile())
            forceKeyframeNow()
        } else if type == "input" {
            injectInput(obj)
        }
    }

    private func sendCaptureError(_ message: String, to target: ClientConn? = nil) {
        let msg: [String: Any] = ["type": "capture_error", "message": message]
        guard let jd = try? JSONSerialization.data(withJSONObject: msg) else { return }
        let pkt = buildDshv(type: .ctrlJson, flags: 0, seq: nextSeq(), payload: jd)
        if let target {
            target.sendBinary(pkt)
        } else {
            broadcast(pkt)
        }
    }

    private func sendCodecSwitch(to target: ClientConn? = nil) {
        let cname = (activeCodec == .h265) ? "h265" : "h264"
        let msg: [String: Any] = [
            "type": "codec_switch",
            "profile": activeProfile,
            "codec": cname,
            "hw": true,
            "width": width,
            "height": height,
            "fps": targetFps,
        ]
        guard let jd = try? JSONSerialization.data(withJSONObject: msg) else { return }
        let pkt = buildDshv(type: .ctrlJson, flags: 0, seq: nextSeq(), payload: jd)
        if let target {
            target.sendBinary(pkt)
            target.sentCodecSwitch = true
        } else {
            for c in clients.values where c.upgraded {
                c.sendBinary(pkt)
                c.sentCodecSwitch = true
            }
        }
    }

    private func applyProfile(_ profile: String) {
        let cid: CodecId = profile.hasPrefix("h265") ? .h265 : .h264
        activeProfile = profile
        activeCodec = cid
        setupEncoderSync(codec: cid)
        sendCodecSwitch(to: nil)
    }

    private func nextSeq() -> UInt32 {
        defer { seq &+= 1 }
        return seq
    }

    private func broadcast(_ data: Data) {
        for cli in clients.values where cli.upgraded {
            cli.sendBinary(data)
        }
    }

    private func setupCaptureAttempt() async -> Bool {
        let hasPerm = CGPreflightScreenCaptureAccess()
        if !hasPerm {
            if !requestedTccOnce {
                requestedTccOnce = true
                DispatchQueue.main.async {
                    _ = CGRequestScreenCaptureAccess()
                }
            }
            let msg = "请在 Mac「系统设置 → 隐私与安全性 → 录屏与系统录音」中开启 DeepSeek Harness 权限"
            queue.async {
                self.captureError = msg
                self.sendCaptureError(msg)
            }
            logMsg("preflight=false (\(msg))")
            return false
        }

        do {
            let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
            guard let display = content.displays.first else {
                let msg = "未检测到 Mac 物理显示器"
                queue.async {
                    self.captureError = msg
                    self.sendCaptureError(msg)
                }
                logMsg(msg)
                return false
            }

            let evenW = max(2, Int(display.width) & ~1)
            let evenH = max(2, Int(display.height) & ~1)

            queue.sync {
                self.width = evenW
                self.height = evenH
                if display.frame.width > 0 && display.frame.height > 0 {
                    self.displayFrame = display.frame
                }
                self.captureError = ""
                self.captureReady = true
                self.setupEncoderSync(codec: self.activeCodec)
                self.sendCodecSwitch(to: nil)
            }

            let filter = SCContentFilter(display: display, excludingWindows: [])
            let cfg = SCStreamConfiguration()
            cfg.width = evenW
            cfg.height = evenH
            cfg.showsCursor = false
            cfg.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
            cfg.minimumFrameInterval = CMTime(value: 1, timescale: Int32(targetFps))
            cfg.queueDepth = 3

            let s = SCStream(filter: filter, configuration: cfg, delegate: self)
            try s.addStreamOutput(self, type: .screen, sampleHandlerQueue: queue)
            try await s.startCapture()
            queue.async {
                self.stream = s
                self.pendingForceKf = true
                logMsg("SCStream capture started \(evenW)x\(evenH) codec=\(self.activeProfile) bitrate=\(self.bitrateKbps)kbps")
                self.scheduleStaticKeyframeFallback()
            }
            return true
        } catch {
            let errText = String(describing: error)
            let friendly = errText.contains("-3801") || errText.lowercased().contains("tcc")
                ? "请在 Mac「系统设置 → 隐私与安全性 → 录屏与系统录音」中开启 DeepSeek Harness 权限"
                : "Mac 屏幕采集初始化失败: \(error.localizedDescription)"
            queue.async {
                self.captureReady = false
                self.captureError = friendly
                self.sendCaptureError(friendly)
            }
            logMsg("capture init error: \(errText)")
            return false
        }
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        logMsg("SCStream stopped with error: \(error)")
        queue.async {
            self.stream = nil
            self.captureReady = false
            self.captureError = "屏幕采集中断: \(error.localizedDescription)"
            self.sendCaptureError(self.captureError)
            self.startCaptureWithRetry()
        }
    }

    private func setupEncoderSync(codec: CodecId) {
        if let old = vtSession { VTCompressionSessionInvalidate(old); vtSession = nil }
        let cmCodec: CMVideoCodecType = (codec == .h265) ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264
        var sess: VTCompressionSession?
        let status = VTCompressionSessionCreate(
            allocator: nil,
            width: Int32(width),
            height: Int32(height),
            codecType: cmCodec,
            encoderSpecification: nil,
            imageBufferAttributes: nil,
            compressedDataAllocator: nil,
            outputCallback: { refcon, _, status, _, sampleBuffer in
                guard status == noErr, let refcon, let sb = sampleBuffer else { return }
                let me = Unmanaged<MacHostScreenDaemon>.fromOpaque(refcon).takeUnretainedValue()
                me.handleEncoded(sb)
            },
            refcon: Unmanaged.passUnretained(self).toOpaque(),
            compressionSessionOut: &sess
        )
        guard status == noErr, let sess else {
            logMsg("VTCompressionSessionCreate failed status=\(status) codec=\(codec)")
            return
        }
        VTSessionSetProperty(sess, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        VTSessionSetProperty(sess, key: kVTCompressionPropertyKey_AllowFrameReordering, value: kCFBooleanFalse)
        VTSessionSetProperty(sess, key: kVTCompressionPropertyKey_ExpectedFrameRate, value: NSNumber(value: targetFps))
        VTSessionSetProperty(sess, key: kVTCompressionPropertyKey_MaxKeyFrameInterval, value: NSNumber(value: max(1, targetFps)))
        applyLiveBitrate(to: sess)
        VTCompressionSessionPrepareToEncodeFrames(sess)
        vtSession = sess
    }

    private func applyLiveBitrate(to session: VTCompressionSession? = nil) {
        guard let sess = session ?? vtSession else { return }
        VTSessionSetProperty(sess, key: kVTCompressionPropertyKey_AverageBitRate, value: NSNumber(value: bitrateKbps * 1000))
        let maxBytesPerWindow = Int(Double(bitrateKbps) * 1000.0 * 1.5 / 8.0 * 0.3)
        VTSessionSetProperty(sess, key: kVTCompressionPropertyKey_DataRateLimits, value: [maxBytesPerWindow, 0.3] as CFArray)
    }

    private func recoverLiveBitrateIfNeeded() {
        guard bitrateKbps < configuredBitrateKbps else { return }
        let now = nowPtsMs()
        let elapsed = now &- UInt32(truncatingIfNeeded: lastBitrateRecoverMs)
        guard elapsed >= 2000 else { return }
        lastBitrateRecoverMs = UInt64(now)
        bitrateKbps = min(configuredBitrateKbps, bitrateKbps + max(200, configuredBitrateKbps / 10))
        applyLiveBitrate()
    }

    private func nowPtsMs() -> UInt32 {
        let elapsedMs = (DispatchTime.now().uptimeNanoseconds &- startUptimeNs) / 1_000_000
        return UInt32(truncatingIfNeeded: elapsedMs)
    }

    private func nextMonotonicPts() -> CMTime {
        if let lp = lastSamplePts, lp.isValid {
            let step = CMTime(value: 1, timescale: Int32(max(1, targetFps)))
            let next = CMTimeAdd(lp, step)
            lastSamplePts = next
            return next
        }
        let fallback = CMTime(value: CMTimeValue(nowPtsMs()), timescale: 1000)
        lastSamplePts = fallback
        return fallback
    }

    private func scheduleStaticKeyframeFallback(delaySec: Double = 0.25) {
        keyframeRetryWork?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            let hasClients = self.clients.values.contains { $0.upgraded && !$0.paused }
            guard hasClients else { return }
            if let pb = self.lastPixelBuffer, let sess = self.vtSession {
                let pts = self.nextMonotonicPts()
                let props = [kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue] as CFDictionary
                self.pendingForceKf = false
                VTCompressionSessionEncodeFrame(sess, imageBuffer: pb, presentationTimeStamp: pts, duration: .invalid, frameProperties: props, sourceFrameRefcon: nil, infoFlagsOut: nil)
            } else {
                self.pendingForceKf = true
                self.scheduleStaticKeyframeFallback(delaySec: 0.35)
            }
        }
        keyframeRetryWork = item
        queue.asyncAfter(deadline: .now() + delaySec, execute: item)
    }

    private func forceKeyframeNow() {
        pendingForceKf = true
        if let pb = lastPixelBuffer, let sess = vtSession {
            let pts = nextMonotonicPts()
            let props = [kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue] as CFDictionary
            pendingForceKf = false
            VTCompressionSessionEncodeFrame(sess, imageBuffer: pb, presentationTimeStamp: pts, duration: .invalid, frameProperties: props, sourceFrameRefcon: nil, infoFlagsOut: nil)
        } else {
            scheduleStaticKeyframeFallback(delaySec: 0.2)
        }
    }

    private func sendCursorNow(to target: ClientConn? = nil) {
        if let loc = CGEvent(source: nil)?.location {
            let moved = (loc != lastCursorPoint)
            if moved || target != nil {
                lastCursorPoint = loc
                var body = Data(count: 13)
                let frame = (displayFrame.width > 0 && displayFrame.height > 0)
                    ? displayFrame
                    : CGDisplayBounds(CGMainDisplayID())
                var nx = Float(max(0, min(1, (loc.x - frame.minX) / CGFloat(max(1, frame.width))))).bitPattern.littleEndian
                var ny = Float(max(0, min(1, (loc.y - frame.minY) / CGFloat(max(1, frame.height))))).bitPattern.littleEndian
                var cseq = nextSeq().littleEndian
                body.replaceSubrange(0..<4, with: Data(bytes: &nx, count: 4))
                body.replaceSubrange(4..<8, with: Data(bytes: &ny, count: 4))
                body.replaceSubrange(8..<12, with: Data(bytes: &cseq, count: 4))
                body[12] = 1
                let pkt = buildDshv(type: .cursorPos, flags: 0, seq: nextSeq(), payload: body)
                if let target { target.sendBinary(pkt) } else { broadcast(pkt) }
            }
        }
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            let cur = NSCursor.currentSystem ?? NSCursor.arrow
            let img = cur.image
            let hot = cur.hotSpot
            guard let tiff = img.tiffRepresentation,
                  let rep = NSBitmapImageRep(data: tiff) else { return }
            let cw = rep.pixelsWide
            let ch = rep.pixelsHigh
            guard cw > 0 && ch > 0, cw <= 128, ch <= 128 else { return }
            var rgba = Data(count: cw * ch * 4)
            rgba.withUnsafeMutableBytes { ptr in
                guard let base = ptr.baseAddress else { return }
                let cs = CGColorSpaceCreateDeviceRGB()
                if let ctx = CGContext(
                    data: base, width: cw, height: ch, bitsPerComponent: 8, bytesPerRow: cw * 4,
                    space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
                ), let cg = rep.cgImage {
                    ctx.draw(cg, in: CGRect(x: 0, y: 0, width: cw, height: ch))
                }
            }
            var h: UInt64 = 14695981039346656037
            for b in rgba { h ^= UInt64(b); h &*= 1099511628211 }
            self.queue.async {
                if h != self.lastCursorHash || target != nil {
                    self.lastCursorHash = h
                    let pkt = buildDshv(
                        type: .cursorShape,
                        flags: 0,
                        seq: self.nextSeq(),
                        payload: self.pktBodyFix(
                            h: h,
                            w: UInt16(clamping: cw),
                            ht: UInt16(clamping: ch),
                            hx: Int16(clamping: Int(hot.x)),
                            hy: Int16(clamping: Int(hot.y)),
                            rgba: rgba
                        )
                    )
                    if let target { target.sendBinary(pkt) } else { self.broadcast(pkt) }
                }
            }
        }
    }

    private func pktBodyFix(h: UInt64, w: UInt16, ht: UInt16, hx: Int16, hy: Int16, rgba: Data) -> Data {
        var body = Data(capacity: 20 + rgba.count)
        var cidLE = h.littleEndian
        var wLE = w.littleEndian
        var hLE = ht.littleEndian
        var hxLE = hx.littleEndian
        var hyLE = hy.littleEndian
        var fmtLE = UInt32(rgba.count).littleEndian
        body.append(Data(bytes: &cidLE, count: 8))
        body.append(Data(bytes: &wLE, count: 2))
        body.append(Data(bytes: &hLE, count: 2))
        body.append(Data(bytes: &hxLE, count: 2))
        body.append(Data(bytes: &hyLE, count: 2))
        body.append(Data(bytes: &fmtLE, count: 4))
        body.append(rgba)
        return body
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen, let pb = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        lastPixelBuffer = pb
        let rawPts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        let pts: CMTime
        if let lp = lastSamplePts, lp.isValid, rawPts.isValid, CMTimeCompare(rawPts, lp) <= 0 {
            pts = nextMonotonicPts()
        } else if rawPts.isValid {
            pts = rawPts
            lastSamplePts = rawPts
        } else {
            pts = nextMonotonicPts()
        }
        let hasClients = clients.values.contains { $0.upgraded && !$0.paused }
        guard hasClients else { return }

        keyframeRetryWork?.cancel()
        sendCursorNow(to: nil)
        guard let sess = vtSession else { return }
        let force = pendingForceKf
        pendingForceKf = false
        let props: CFDictionary? = force ? ([kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue] as CFDictionary) : nil
        VTCompressionSessionEncodeFrame(sess, imageBuffer: pb, presentationTimeStamp: pts, duration: .invalid, frameProperties: props, sourceFrameRefcon: nil, infoFlagsOut: nil)
    }

    private func handleEncoded(_ sb: CMSampleBuffer) {
        let fmtDesc = CMSampleBufferGetFormatDescription(sb)
        let codecSubType = fmtDesc.map { CMFormatDescriptionGetMediaSubType($0) }
        let isH265 = (codecSubType == kCMVideoCodecType_HEVC) || (codecSubType == nil && activeCodec == .h265)
        let codecId: CodecId = isH265 ? .h265 : .h264
        let (nalData, isKey) = annexB(from: sb, isH265: isH265)
        guard !nalData.isEmpty else { return }
        let cmPts = CMSampleBufferGetPresentationTimeStamp(sb)
        let sec = CMTimeGetSeconds(cmPts)
        let ptsMs: UInt32 = (cmPts.isValid && sec.isFinite && sec >= 0)
            ? UInt32(truncatingIfNeeded: UInt64(sec * 1000.0))
            : nowPtsMs()
        var payload = Data(capacity: 8 + nalData.count)
        let flags: UInt16 = isKey ? 0x03 : 0x00
        payload.append(codecId.rawValue)
        payload.append(UInt8(flags & 0xff))
        payload.append(contentsOf: [0, 0])
        var ptsLE = ptsMs.littleEndian
        payload.append(Data(bytes: &ptsLE, count: 4))
        payload.append(nalData)
        queue.async { [weak self] in
            guard let self else { return }
            let pkt = buildDshv(type: .videoFrame, flags: flags, seq: self.nextSeq(), payload: payload)
            var dropped = false
            for cli in self.clients.values where cli.upgraded && !cli.paused {
                if !cli.sendBinary(pkt, dropIfBusy: true) { dropped = true }
            }
            if dropped {
                self.lastBitrateRecoverMs = UInt64(self.nowPtsMs())
                self.bitrateKbps = max(800, self.bitrateKbps * 4 / 5)
                self.applyLiveBitrate()
                self.forceKeyframeNow()
            } else {
                self.recoverLiveBitrateIfNeeded()
            }
        }
    }

    private func ensureAccessibilityTrusted() -> Bool {
        if AXIsProcessTrusted() { return true }
        if !requestedAxOnce {
            requestedAxOnce = true
            DispatchQueue.main.async {
                let opts = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
                _ = AXIsProcessTrustedWithOptions(opts)
            }
            let msg = "请在 Mac「系统设置 → 隐私与安全性 → 辅助功能」中开启 DeepSeek Harness 权限，以启用键鼠控制"
            logMsg("AXIsProcessTrusted=false (\(msg))")
            sendCaptureError(msg)
        }
        return false
    }

    private func postMouseMoved(to pt: CGPoint, dragButton: CGMouseButton? = nil) {
        let prev = lastInjectedPoint ?? pt
        let dx = Int64((pt.x - prev.x).rounded())
        let dy = Int64((pt.y - prev.y).rounded())
        lastInjectedPoint = pt
        let type: CGEventType
        let btn: CGMouseButton
        if let dragButton {
            btn = dragButton
            switch dragButton {
            case .left: type = .leftMouseDragged
            case .right: type = .rightMouseDragged
            default: type = .otherMouseDragged
            }
        } else {
            btn = .left
            type = .mouseMoved
        }
        guard let ev = CGEvent(mouseEventSource: eventSource, mouseType: type, mouseCursorPosition: pt, mouseButton: btn) else { return }
        ev.flags = []
        ev.setIntegerValueField(.mouseEventDeltaX, value: dx)
        ev.setIntegerValueField(.mouseEventDeltaY, value: dy)
        if dragButton != nil {
            ev.setIntegerValueField(.mouseEventClickState, value: 1)
            ev.setIntegerValueField(.mouseEventNumber, value: activeMouseEventNumber)
        }
        ev.post(tap: .cghidEventTap)
    }

    private func postMouseButton(_ type: CGEventType, button: CGMouseButton, at pt: CGPoint, clickState: Int64, eventNumber: Int64) {
        guard let ev = CGEvent(mouseEventSource: eventSource, mouseType: type, mouseCursorPosition: pt, mouseButton: button) else { return }
        ev.flags = []
        ev.setIntegerValueField(.mouseEventClickState, value: clickState)
        ev.setIntegerValueField(.mouseEventNumber, value: eventNumber)
        ev.post(tap: .cghidEventTap)
    }

    private func injectInput(_ obj: [String: Any]) {
        guard let kind = (obj["kind"] as? String) else { return }
        guard ensureAccessibilityTrusted() else { return }
        let nx = max(0.0, min(1.0, obj["x"] as? Double ?? 0.5))
        let ny = max(0.0, min(1.0, obj["y"] as? Double ?? 0.5))
        let frame = (displayFrame.width > 0 && displayFrame.height > 0)
            ? displayFrame
            : CGDisplayBounds(CGMainDisplayID())
        let pt = CGPoint(
            x: frame.minX + nx * Double(frame.width),
            y: frame.minY + ny * Double(frame.height)
        )
        let buttonIdx = obj["button"] as? Int ?? 1
        let btn: CGMouseButton = (buttonIdx == 3) ? .right : (buttonIdx == 2 ? .center : .left)

        switch kind {
        case "move":
            postMouseMoved(to: pt, dragButton: pressedMouseButton)
        case "down":
            if pressedMouseButton == nil && lastInjectedPoint != pt {
                postMouseMoved(to: pt, dragButton: nil)
                usleep(2500)
            }
            activeMouseEventNumber &+= 1
            pressedMouseButton = btn
            let t: CGEventType = btn == .right ? .rightMouseDown : (btn == .center ? .otherMouseDown : .leftMouseDown)
            postMouseButton(t, button: btn, at: pt, clickState: 1, eventNumber: activeMouseEventNumber)
        case "up":
            if pressedMouseButton != nil && lastInjectedPoint != pt {
                postMouseMoved(to: pt, dragButton: btn)
                usleep(1500)
            }
            let t: CGEventType = btn == .right ? .rightMouseUp : (btn == .center ? .otherMouseUp : .leftMouseUp)
            postMouseButton(t, button: btn, at: pt, clickState: 1, eventNumber: activeMouseEventNumber)
            if pressedMouseButton == btn { pressedMouseButton = nil }
        case "click":
            pressedMouseButton = nil
            if lastInjectedPoint != pt {
                postMouseMoved(to: pt, dragButton: nil)
                usleep(3000)
            }
            let isDouble = obj["double"] as? Bool ?? false
            let downT: CGEventType = btn == .right ? .rightMouseDown : (btn == .center ? .otherMouseDown : .leftMouseDown)
            let upT: CGEventType = btn == .right ? .rightMouseUp : (btn == .center ? .otherMouseUp : .leftMouseUp)
            let count = isDouble ? 2 : 1
            for clickState in 1...count {
                activeMouseEventNumber &+= 1
                let evNum = activeMouseEventNumber
                postMouseButton(downT, button: btn, at: pt, clickState: Int64(clickState), eventNumber: evNum)
                usleep(6000)
                postMouseButton(upT, button: btn, at: pt, clickState: Int64(clickState), eventNumber: evNum)
                if clickState < count { usleep(18000) }
            }
        case "wheel":
            if pressedMouseButton == nil && lastInjectedPoint != pt {
                postMouseMoved(to: pt, dragButton: nil)
                usleep(1500)
            }
            let deltaY = obj["deltaY"] as? Int ?? 0
            if deltaY != 0 {
                let lines = Int32(max(-15, min(15, -deltaY)))
                if let ev = CGEvent(scrollWheelEvent2Source: eventSource, units: .line, wheelCount: 1, wheel1: lines, wheel2: 0, wheel3: 0) {
                    ev.flags = []
                    ev.post(tap: .cghidEventTap)
                }
            }
        case "key":
            if let combo = obj["combo"] as? String, !combo.isEmpty {
                postKeyCombo(combo)
            }
        case "type":
            if let text = obj["text"] as? String, !text.isEmpty {
                postUnicodeText(text)
            }
        default:
            break
        }
    }

    private func postVirtualKey(_ code: CGKeyCode, flags: CGEventFlags) {
        let down = CGEvent(keyboardEventSource: eventSource, virtualKey: code, keyDown: true)
        let up = CGEvent(keyboardEventSource: eventSource, virtualKey: code, keyDown: false)
        down?.flags = flags
        up?.flags = flags
        down?.post(tap: .cghidEventTap)
        usleep(1500)
        up?.post(tap: .cghidEventTap)
    }

    private func postKeyCombo(_ combo: String) {
        let parts = combo.split(separator: "+").map { String($0) }
        guard let keyName = parts.last else { return }
        // 单独按下的修饰键（例如浏览器发送的 Shift/Control/Meta/Alt）不作为字符敲出
        if ["shift", "control", "ctrl", "alt", "option", "meta", "command", "cmd", "super", "capslock"].contains(keyName.lowercased()),
           parts.count == 1 {
            return
        }
        var flags: CGEventFlags = []
        for mod in parts.dropLast() {
            switch mod.lowercased() {
            case "ctrl", "control": flags.insert(.maskControl)
            case "shift": flags.insert(.maskShift)
            case "alt", "option": flags.insert(.maskAlternate)
            case "cmd", "meta", "super": flags.insert(.maskCommand)
            default: break
            }
        }
        if let code = mapMacKeyCode(keyName) {
            postVirtualKey(code, flags: flags)
        } else if keyName.count == 1, let ch = keyName.lowercased().first, let code = mapAsciiCharKeyCode(ch) {
            postVirtualKey(code, flags: flags)
        } else {
            postUnicodeText(keyName)
        }
    }

    private func postUnicodeText(_ text: String) {
        for ch in text {
            if ch == "\n" || ch == "\r" {
                postVirtualKey(36, flags: [])
                continue
            }
            if ch == "\t" {
                postVirtualKey(48, flags: [])
                continue
            }
            if ch == " " {
                postVirtualKey(49, flags: [])
                continue
            }
            var units = Array(String(ch).utf16)
            guard !units.isEmpty else { continue }
            let down = CGEvent(keyboardEventSource: eventSource, virtualKey: 0, keyDown: true)
            let up = CGEvent(keyboardEventSource: eventSource, virtualKey: 0, keyDown: false)
            down?.flags = []
            up?.flags = []
            down?.keyboardSetUnicodeString(stringLength: units.count, unicodeString: &units)
            up?.keyboardSetUnicodeString(stringLength: units.count, unicodeString: &units)
            down?.post(tap: .cghidEventTap)
            usleep(1200)
            up?.post(tap: .cghidEventTap)
        }
    }

    private func mapMacKeyCode(_ name: String) -> CGKeyCode? {
        switch name.lowercased() {
        case "escape", "esc": return 53
        case "tab": return 48
        case "return", "enter": return 36
        case "backspace": return 51
        case "delete", "forwarddelete": return 117
        case "space", " ": return 49
        case "left", "arrowleft": return 123
        case "right", "arrowright": return 124
        case "down", "arrowdown": return 125
        case "up", "arrowup": return 126
        case "home": return 115
        case "end": return 119
        case "pageup": return 116
        case "pagedown": return 121
        case "f1": return 122
        case "f2": return 120
        case "f3": return 99
        case "f4": return 118
        case "f5": return 96
        case "f6": return 97
        case "f7": return 98
        case "f8": return 100
        case "f9": return 101
        case "f10": return 109
        case "f11": return 103
        case "f12": return 111
        default: return nil
        }
    }

    private func mapAsciiCharKeyCode(_ ch: Character) -> CGKeyCode? {
        let table: [Character: CGKeyCode] = [
            "a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9,
            "b": 11, "q": 12, "w": 13, "e": 14, "r": 15, "y": 16, "t": 17, "1": 18, "2": 19,
            "3": 20, "4": 21, "6": 22, "5": 23, "=": 24, "9": 25, "7": 26, "-": 27, "8": 28,
            "0": 29, "]": 30, "o": 31, "u": 32, "[": 33, "i": 34, "p": 35, "l": 37, "j": 38,
            "'": 39, "k": 40, ";": 41, "\\": 42, ",": 43, "/": 44, "n": 45, "m": 46, ".": 47,
            " ": 49, "`": 50,
        ]
        return table[ch]
    }
}

signal(SIGINT) { _ in exit(0) }
signal(SIGTERM) { _ in exit(0) }

// Initialize Cocoa WindowServer connection cleanly so ScreenCaptureKit / NSCursor / CGRequestScreenCaptureAccess work
_ = NSApplication.shared
NSApplication.shared.setActivationPolicy(.prohibited)

var port: UInt16 = 6210
var token = ""
var fps = 30
var bitrateKbps = 10000
var source = ""
let args = CommandLine.arguments
var argIdx = 1
while argIdx < args.count {
    let a = args[argIdx]
    if a == "--port", argIdx + 1 < args.count {
        port = UInt16(args[argIdx + 1]) ?? 6210
        argIdx += 2
    } else if a == "--token", argIdx + 1 < args.count {
        token = args[argIdx + 1]
        argIdx += 2
    } else if a == "--fps", argIdx + 1 < args.count {
        fps = Int(args[argIdx + 1]) ?? 30
        argIdx += 2
    } else if a == "--bitrate", argIdx + 1 < args.count {
        bitrateKbps = Int(args[argIdx + 1]) ?? 10000
        argIdx += 2
    } else if a == "--source", argIdx + 1 < args.count {
        source = args[argIdx + 1]
        argIdx += 2
    } else if (a == "--host" || a == "--display"), argIdx + 1 < args.count {
        argIdx += 2
    } else {
        argIdx += 1
    }
}

let daemon = MacHostScreenDaemon(port: port, token: token, fps: fps, bitrateKbps: bitrateKbps, source: source)
try daemon.start()
NSApplication.shared.run()
