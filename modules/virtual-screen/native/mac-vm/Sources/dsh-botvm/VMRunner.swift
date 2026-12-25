import Foundation
import Virtualization

struct SharedMount {
    let tag: String
    let path: String
    let readOnly: Bool
}

struct PortForward {
    let host: String
    let hostPort: UInt16
    let guestPort: UInt32
}

struct VMOptions {
    var kernelPath: String = ""
    var initrdPath: String = ""
    var rootfsPath: String = ""
    var cmdline: String = "console=hvc0 root=/dev/vda rw quiet cgroup_enable=memory swapaccount=1"
    var cpus: Int = 2
    var memoryMB: UInt64 = 2048
    var idleMemoryMB: UInt64 = 512
    var mounts: [SharedMount] = []
    var portForwards: [PortForward] = []
    var consoleLogPath: String = ""
    var pidFilePath: String = ""
    var extraEnv: [String] = []
}

final class VMRunner: NSObject, VZVirtualMachineDelegate {
    private let options: VMOptions
    private let vmQueue = DispatchQueue(label: "dsh.botvm.main", qos: .userInteractive)
    private var vm: VZVirtualMachine?
    private var proxies: [VsockProxy] = []
    private var consoleLogHandle: FileHandle?
    private var consoleReadPipe: Pipe?
    private var stopping = false
    private var activeMemoryBytes: UInt64 = 0
    private var idleMemoryBytes: UInt64 = 0

    init(options: VMOptions) {
        self.options = options
        super.init()
    }

    func start() throws {
        let config = VZVirtualMachineConfiguration()

        // 1. CPU count clamped to Virtualization.framework limits
        let minCpu = VZVirtualMachineConfiguration.minimumAllowedCPUCount
        let maxCpu = VZVirtualMachineConfiguration.maximumAllowedCPUCount
        config.cpuCount = max(minCpu, min(maxCpu, options.cpus))

        // 2. Memory size clamped to Virtualization.framework limits (1 MiB aligned)
        let minMem = VZVirtualMachineConfiguration.minimumAllowedMemorySize
        let maxMem = VZVirtualMachineConfiguration.maximumAllowedMemorySize
        let requestedBytes = options.memoryMB * 1024 * 1024
        let clampedMem = max(minMem, min(maxMem, requestedBytes))
        config.memorySize = clampedMem
        self.activeMemoryBytes = clampedMem
        self.idleMemoryBytes = max(minMem, min(clampedMem, options.idleMemoryMB * 1024 * 1024))

        // 3. Linux boot loader
        let kernelURL = URL(fileURLWithPath: options.kernelPath)
        guard FileManager.default.fileExists(atPath: kernelURL.path) else {
            throw NSError(domain: "VMRunner", code: 10, userInfo: [NSLocalizedDescriptionKey: "Kernel not found: \(kernelURL.path)"])
        }
        let bootLoader = VZLinuxBootLoader(kernelURL: kernelURL)
        if !options.initrdPath.isEmpty {
            let initrdURL = URL(fileURLWithPath: options.initrdPath)
            guard FileManager.default.fileExists(atPath: initrdURL.path) else {
                throw NSError(domain: "VMRunner", code: 11, userInfo: [NSLocalizedDescriptionKey: "Initrd not found: \(initrdURL.path)"])
            }
            bootLoader.initialRamdiskURL = initrdURL
        }

        var fullCmdline = options.cmdline
        if let firstForward = options.portForwards.first {
            fullCmdline += " dsh.gw_port=\(firstForward.guestPort)"
        }
        for kv in options.extraEnv {
            fullCmdline += " dsh.env.\(kv)"
        }
        bootLoader.commandLine = fullCmdline
        config.bootLoader = bootLoader

        // 4. Platform
        config.platform = VZGenericPlatformConfiguration()

        // 5. Rootfs Virtio block device
        let rootfsURL = URL(fileURLWithPath: options.rootfsPath)
        guard FileManager.default.fileExists(atPath: rootfsURL.path) else {
            throw NSError(domain: "VMRunner", code: 12, userInfo: [NSLocalizedDescriptionKey: "Rootfs not found: \(rootfsURL.path)"])
        }
        let diskAttachment = try VZDiskImageStorageDeviceAttachment(url: rootfsURL, readOnly: false)
        let blockDevice = VZVirtioBlockDeviceConfiguration(attachment: diskAttachment)
        config.storageDevices = [blockDevice]

        // 6. VirtioFS shared directories (botscreen code RO + data dir RW)
        var fsDevices: [VZDirectorySharingDeviceConfiguration] = []
        for mount in options.mounts {
            let dirURL = URL(fileURLWithPath: mount.path, isDirectory: true)
            if !FileManager.default.fileExists(atPath: dirURL.path) {
                try FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)
            }
            let sharedDir = VZSharedDirectory(url: dirURL, readOnly: mount.readOnly)
            let share = VZSingleDirectoryShare(directory: sharedDir)
            let fsConfig = VZVirtioFileSystemDeviceConfiguration(tag: mount.tag)
            fsConfig.share = share
            fsDevices.append(fsConfig)
        }
        config.directorySharingDevices = fsDevices

        // 7. NAT networking (outbound internet for browser/apps inside VM)
        let netDevice = VZVirtioNetworkDeviceConfiguration()
        netDevice.attachment = VZNATNetworkDeviceAttachment()
        config.networkDevices = [netDevice]

        // 8. Dynamic Memory Balloon (returns freed Linux pages to macOS on idle)
        config.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]

        // 9. Virtio-vsock (deterministic localhost <-> guest gateway tunnel)
        config.socketDevices = [VZVirtioSocketDeviceConfiguration()]

        // 10. Hardware entropy
        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]

        // 11. Serial console -> log file (or /dev/null)
        let serialConfig = VZVirtioConsoleDeviceSerialPortConfiguration()
        let readPipe = Pipe()
        self.consoleReadPipe = readPipe
        let logHandle = openConsoleLog(path: options.consoleLogPath)
        self.consoleLogHandle = logHandle
        serialConfig.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: readPipe.fileHandleForReading,
            fileHandleForWriting: logHandle
        )
        config.serialPorts = [serialConfig]

        // Validate configuration
        try config.validate()

        let machine = VZVirtualMachine(configuration: config, queue: vmQueue)
        machine.delegate = self
        self.vm = machine

        // Write PID file if requested
        if !options.pidFilePath.isEmpty {
            let pidDir = URL(fileURLWithPath: options.pidFilePath).deletingLastPathComponent()
            try? FileManager.default.createDirectory(at: pidDir, withIntermediateDirectories: true)
            try? "\(ProcessInfo.processInfo.processIdentifier)\n".write(
                toFile: options.pidFilePath,
                atomically: true,
                encoding: .utf8
            )
        }

        // Start VM on dedicated queue
        vmQueue.async { [weak self] in
            guard let self = self, let machine = self.vm else { return }
            machine.start { result in
                switch result {
                case .failure(let error):
                    emitEvent("error", ["message": "VM start failed: \(error.localizedDescription)"])
                    self.cleanupAndExit(code: 1)
                case .success:
                    do {
                        try self.startVsockProxies(machine: machine)
                        emitEvent("started", [
                            "pid": ProcessInfo.processInfo.processIdentifier,
                            "cpus": config.cpuCount,
                            "memoryMB": Int(self.activeMemoryBytes / (1024 * 1024)),
                            "idleMemoryMB": Int(self.idleMemoryBytes / (1024 * 1024)),
                        ])
                    } catch {
                        emitEvent("error", ["message": "Vsock proxy failed: \(error.localizedDescription)"])
                        self.stopGracefully(exitCode: 1)
                    }
                }
            }
        }
    }

    private func openConsoleLog(path: String) -> FileHandle {
        if !path.isEmpty {
            let url = URL(fileURLWithPath: path)
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            if !FileManager.default.fileExists(atPath: path) {
                FileManager.default.createFile(atPath: path, contents: nil)
            }
            if let fh = FileHandle(forWritingAtPath: path) {
                fh.seekToEndOfFile()
                return fh
            }
        }
        return FileHandle(forWritingAtPath: "/dev/null") ?? FileHandle.standardError
    }

    private func startVsockProxies(machine: VZVirtualMachine) throws {
        guard let socketDevice = machine.socketDevices.first as? VZVirtioSocketDevice else {
            throw NSError(domain: "VMRunner", code: 20, userInfo: [NSLocalizedDescriptionKey: "No VZVirtioSocketDevice attached"])
        }
        for pf in options.portForwards {
            let proxy = VsockProxy(
                listenHost: pf.host,
                listenPort: pf.hostPort,
                guestPort: pf.guestPort,
                vmQueue: vmQueue,
                socketDevice: socketDevice
            )
            try proxy.start()
            proxies.append(proxy)
        }
    }

    /// Inflate balloon to reclaim idle Linux memory back to macOS (triggered by SIGUSR1).
    func shrinkMemory() {
        vmQueue.async { [weak self] in
            guard let self = self, let machine = self.vm else { return }
            guard let balloon = machine.memoryBalloonDevices.first as? VZVirtioTraditionalMemoryBalloonDevice else {
                return
            }
            balloon.targetVirtualMachineMemorySize = self.idleMemoryBytes
            emitEvent("balloon", ["mode": "shrink", "targetMB": Int(self.idleMemoryBytes / (1024 * 1024))])
        }
    }

    /// Restore full memory target when screens become active again (triggered by SIGUSR2).
    func restoreMemory() {
        vmQueue.async { [weak self] in
            guard let self = self, let machine = self.vm else { return }
            guard let balloon = machine.memoryBalloonDevices.first as? VZVirtioTraditionalMemoryBalloonDevice else {
                return
            }
            balloon.targetVirtualMachineMemorySize = self.activeMemoryBytes
            emitEvent("balloon", ["mode": "restore", "targetMB": Int(self.activeMemoryBytes / (1024 * 1024))])
        }
    }

    func stopGracefully(exitCode: Int32 = 0) {
        vmQueue.async { [weak self] in
            guard let self = self else { return }
            if self.stopping { return }
            self.stopping = true

            for proxy in self.proxies {
                proxy.stop()
            }
            self.proxies.removeAll()

            guard let machine = self.vm else {
                self.cleanupAndExit(code: exitCode)
                return
            }

            if machine.canRequestStop {
                do {
                    try machine.requestStop()
                    emitEvent("stopping", ["graceful": true])
                } catch {
                    // Fall through to force stop below
                }
            }

            // Hard stop deadline if guest ignores ACPI shutdown
            self.vmQueue.asyncAfter(deadline: .now() + 6.0) { [weak self] in
                guard let self = self, let machine = self.vm else { return }
                if machine.canStop {
                    machine.stop { _ in
                        self.cleanupAndExit(code: exitCode)
                    }
                } else {
                    self.cleanupAndExit(code: exitCode)
                }
            }
        }
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        emitEvent("stopped", ["reason": "guest_halt"])
        cleanupAndExit(code: 0)
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        emitEvent("stopped", ["reason": "error", "message": error.localizedDescription])
        cleanupAndExit(code: 1)
    }

    private func cleanupAndExit(code: Int32) {
        for proxy in proxies {
            proxy.stop()
        }
        proxies.removeAll()
        if !options.pidFilePath.isEmpty {
            try? FileManager.default.removeItem(atPath: options.pidFilePath)
        }
        try? consoleLogHandle?.close()
        exit(code)
    }
}

func emitEvent(_ event: String, _ extra: [String: Any] = [:]) {
    var payload = extra
    payload["event"] = event
    payload["ts"] = Date().timeIntervalSince1970
    if let data = try? JSONSerialization.data(withJSONObject: payload),
       let text = String(data: data, encoding: .utf8) {
        FileHandle.standardError.write(Data((text + "\n").utf8))
    }
}
