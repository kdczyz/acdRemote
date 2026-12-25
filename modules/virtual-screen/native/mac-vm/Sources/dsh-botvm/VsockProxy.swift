import Foundation
import Virtualization
import Darwin

/// Bidirectional TCP (127.0.0.1:hostPort) <-> Virtio-vsock (guestPort) bridge.
///
/// Why vsock instead of NAT DHCP IP lookup?
/// - Deterministic localhost binding with zero `/var/db/dhcpd_leases` race conditions.
/// - Works immediately as soon as guest init starts `vsock-bridge.py`.
/// - Uses a non-blocking 2-fd `poll()` state machine per connection so delayed responses,
///   `O_NONBLOCK` fds (`VZVirtioSocketConnection.fileDescriptor` and accepted sockets on macOS),
///   half-closes (`SHUT_WR`), SSE streams, and 60fps binary WebSocket (`DSH1`) frames never
///   drop packets on `EAGAIN`/`EWOULDBLOCK`.
final class VsockProxy {
    private let listenHost: String
    private let listenPort: UInt16
    private let guestPort: UInt32
    private let vmQueue: DispatchQueue
    private weak var socketDevice: VZVirtioSocketDevice?

    private let acceptQueue = DispatchQueue(label: "dsh.botvm.vsock.accept", qos: .userInteractive)
    private var listenFd: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private var stopped = false

    init(listenHost: String, listenPort: UInt16, guestPort: UInt32, vmQueue: DispatchQueue, socketDevice: VZVirtioSocketDevice) {
        self.listenHost = listenHost
        self.listenPort = listenPort
        self.guestPort = guestPort
        self.vmQueue = vmQueue
        self.socketDevice = socketDevice
    }

    deinit {
        stop()
    }

    func start() throws {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "socket() failed"])
        }

        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        Self.setNonBlocking(fd)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = listenPort.bigEndian
        let bindIP = listenHost.isEmpty ? "127.0.0.1" : listenHost
        guard inet_pton(AF_INET, bindIP, &addr.sin_addr) == 1 else {
            Darwin.close(fd)
            throw NSError(domain: "VsockProxy", code: 2, userInfo: [NSLocalizedDescriptionKey: "Invalid listen host: \(bindIP)"])
        }

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err), userInfo: [NSLocalizedDescriptionKey: "bind(\(bindIP):\(listenPort)) failed (errno \(err))"])
        }

        guard Darwin.listen(fd, 128) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err), userInfo: [NSLocalizedDescriptionKey: "listen() failed"])
        }

        self.listenFd = fd

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
        source.setEventHandler { [weak self] in
            self?.acceptPending()
        }
        source.setCancelHandler {
            Darwin.close(fd)
        }
        self.acceptSource = source
        source.resume()
    }

    func stop() {
        guard !stopped else { return }
        stopped = true
        acceptSource?.cancel()
        acceptSource = nil
        listenFd = -1
    }

    static func setNonBlocking(_ fd: Int32) {
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
    }

    private func acceptPending() {
        guard listenFd >= 0 else { return }
        while true {
            var clientAddr = sockaddr_in()
            var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFd = withUnsafeMutablePointer(to: &clientAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.accept(listenFd, $0, &addrLen)
                }
            }
            if clientFd < 0 {
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    return
                }
                return
            }

            var yes: Int32 = 1
            setsockopt(clientFd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(clientFd, IPPROTO_TCP, TCP_NODELAY, &yes, socklen_t(MemoryLayout<Int32>.size))
            Self.setNonBlocking(clientFd)

            bridgeClient(clientFd: clientFd)
        }
    }

    private func bridgeClient(clientFd: Int32) {
        vmQueue.async { [weak self] in
            guard let self = self, let device = self.socketDevice else {
                Darwin.close(clientFd)
                return
            }
            device.connect(toPort: self.guestPort) { result in
                switch result {
                case .failure:
                    Darwin.close(clientFd)
                case .success(let connection):
                    let session = BridgeSession(clientFd: clientFd, vsockConn: connection)
                    session.start()
                }
            }
        }
    }
}

/// Full-duplex non-blocking 2-fd `poll()` bridge.
///
/// Retains `VZVirtioSocketConnection` for the entire lifetime of the session so ARC never
/// closes its underlying file descriptor while bytes are still in flight. Runs on a dedicated
/// detached `Thread` (avoiding GCD's 64-thread concurrent queue cap under many keep-alive / WS streams).
private final class BridgeSession {
    private let clientFd: Int32
    private let vsockConn: VZVirtioSocketConnection
    private let vsockFd: Int32

    init(clientFd: Int32, vsockConn: VZVirtioSocketConnection) {
        self.clientFd = clientFd
        self.vsockConn = vsockConn
        self.vsockFd = vsockConn.fileDescriptor
        var yes: Int32 = 1
        setsockopt(vsockFd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        VsockProxy.setNonBlocking(clientFd)
        VsockProxy.setNonBlocking(vsockFd)
    }

    func start() {
        Thread.detachNewThread { [self] in
            self.runLoop()
            self.cleanup()
        }
    }

    private func runLoop() {
        let cap = 65536
        let c2vBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: cap)
        let v2cBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: cap)
        defer {
            c2vBuf.deallocate()
            v2cBuf.deallocate()
        }

        var c2vOff = 0
        var c2vLen = 0
        var v2cOff = 0
        var v2cLen = 0

        var clientReadEOF = false
        var vsockReadEOF = false
        var clientWriteClosed = false
        var vsockWriteClosed = false

        var pfds = [
            pollfd(fd: clientFd, events: 0, revents: 0),
            pollfd(fd: vsockFd, events: 0, revents: 0),
        ]

        while true {
            // Propagate half-closes once pending buffered bytes have drained.
            if clientReadEOF && c2vOff == c2vLen && !vsockWriteClosed {
                _ = Darwin.shutdown(vsockFd, SHUT_WR)
                vsockWriteClosed = true
            }
            if vsockReadEOF && v2cOff == v2cLen && !clientWriteClosed {
                _ = Darwin.shutdown(clientFd, SHUT_WR)
                clientWriteClosed = true
            }

            // Done once both sides reached EOF and all buffered bytes are flushed.
            if vsockWriteClosed && clientWriteClosed {
                break
            }

            var cEvents: Int16 = 0
            var vEvents: Int16 = 0

            if !clientReadEOF && !vsockWriteClosed && c2vOff == c2vLen {
                cEvents |= Int16(POLLIN)
            }
            if !clientWriteClosed && v2cOff < v2cLen {
                cEvents |= Int16(POLLOUT)
            }
            if !vsockReadEOF && !clientWriteClosed && v2cOff == v2cLen {
                vEvents |= Int16(POLLIN)
            }
            if !vsockWriteClosed && c2vOff < c2vLen {
                vEvents |= Int16(POLLOUT)
            }

            if cEvents == 0 && vEvents == 0 {
                break
            }

            pfds[0].fd = cEvents != 0 ? clientFd : -1
            pfds[0].events = cEvents
            pfds[0].revents = 0
            pfds[1].fd = vEvents != 0 ? vsockFd : -1
            pfds[1].events = vEvents
            pfds[1].revents = 0

            let rc = Darwin.poll(&pfds, 2, -1)
            if rc < 0 {
                if errno == EINTR { continue }
                break
            }
            if rc == 0 {
                continue
            }

            let cRev = pfds[0].revents
            let vRev = pfds[1].revents

            if (cRev & Int16(POLLNVAL)) != 0 || (vRev & Int16(POLLNVAL)) != 0 {
                break
            }

            // 1. Read from client -> c2vBuf (note: on macOS POLLHUP may arrive alongside unread POLLIN bytes)
            if !clientReadEOF && c2vOff == c2vLen && (cRev & Int16(POLLIN | POLLHUP | POLLERR)) != 0 {
                let n = Darwin.read(clientFd, c2vBuf, cap)
                if n > 0 {
                    c2vOff = 0
                    c2vLen = n
                } else if n == 0 {
                    clientReadEOF = true
                } else if errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR {
                    clientReadEOF = true
                }
            }

            // 2. Write c2vBuf -> vsock
            if !vsockWriteClosed && c2vOff < c2vLen {
                let n = Darwin.write(vsockFd, c2vBuf.advanced(by: c2vOff), c2vLen - c2vOff)
                if n > 0 {
                    c2vOff += n
                    if c2vOff == c2vLen {
                        c2vOff = 0
                        c2vLen = 0
                    }
                } else if n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR {
                    c2vOff = 0
                    c2vLen = 0
                    clientReadEOF = true
                    vsockWriteClosed = true
                }
            }

            // 3. Read from vsock -> v2cBuf
            if !vsockReadEOF && v2cOff == v2cLen && (vRev & Int16(POLLIN | POLLHUP | POLLERR)) != 0 {
                let n = Darwin.read(vsockFd, v2cBuf, cap)
                if n > 0 {
                    v2cOff = 0
                    v2cLen = n
                } else if n == 0 {
                    vsockReadEOF = true
                } else if errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR {
                    vsockReadEOF = true
                }
            }

            // 4. Write v2cBuf -> client
            if !clientWriteClosed && v2cOff < v2cLen {
                let n = Darwin.write(clientFd, v2cBuf.advanced(by: v2cOff), v2cLen - v2cOff)
                if n > 0 {
                    v2cOff += n
                    if v2cOff == v2cLen {
                        v2cOff = 0
                        v2cLen = 0
                    }
                } else if n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR {
                    // Client disconnected; abort whole session cleanly.
                    break
                }
            }
        }
    }

    private func cleanup() {
        Darwin.close(clientFd)
        vsockConn.close()
    }
}
