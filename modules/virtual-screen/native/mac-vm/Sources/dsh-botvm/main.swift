import Foundation
import Virtualization
import Darwin

private func printUsage() {
    let text = """
    dsh-botvm - Minimal Apple Virtualization.framework Linux MicroVM runner for DSH BotScreen

    Usage:
      dsh-botvm --kernel <vmlinuz> --rootfs <rootfs.img> [options]
      dsh-botvm --check

    Options:
      --kernel <path>             Linux kernel image (uncompressed or vmlinuz)
      --initrd <path>             Optional initramfs image
      --rootfs <path>             Writable ext4 rootfs image
      --cmdline <string>          Linux kernel command line
      --cpus <n>                  Virtual CPU count (default: 2)
      --memory-mb <mb>            Maximum VM memory in MiB (default: 2048)
      --idle-memory-mb <mb>       Balloon shrink target in MiB on SIGUSR1 (default: 512)
      --mount <tag:path[:ro|rw]>  VirtioFS shared directory (repeatable)
      --port-forward <host:hp:gp> Host TCP -> Guest vsock port forward (repeatable)
      --console-log <path>        Serial console output log file
      --pid-file <path>           PID file path
      --check                     Print JSON capability probe and exit
      --version                   Print version and exit
    """
    FileHandle.standardError.write(Data((text + "\n").utf8))
}

private func parseMount(_ spec: String) throws -> SharedMount {
    // Format: tag:path:ro  or tag:path:rw  or tag:path
    let parts = spec.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
    guard parts.count >= 2 else {
        throw NSError(domain: "CLI", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid --mount spec: \(spec)"])
    }
    let tag = parts[0]
    let last = parts.last ?? ""
    var readOnly = false
    let path: String
    if parts.count >= 3 && (last == "ro" || last == "rw") {
        readOnly = (last == "ro")
        path = parts[1..<(parts.count - 1)].joined(separator: ":")
    } else {
        path = parts[1...].joined(separator: ":")
    }
    guard !tag.isEmpty && !path.isEmpty else {
        throw NSError(domain: "CLI", code: 2, userInfo: [NSLocalizedDescriptionKey: "Empty tag or path in --mount: \(spec)"])
    }
    return SharedMount(tag: tag, path: path, readOnly: readOnly)
}

private func parsePortForward(_ spec: String) throws -> PortForward {
    // Format: 127.0.0.1:6200:6200  or 6200:6200
    let parts = spec.split(separator: ":").map(String.init)
    if parts.count == 2, let hp = UInt16(parts[0]), let gp = UInt32(parts[1]) {
        return PortForward(host: "127.0.0.1", hostPort: hp, guestPort: gp)
    }
    if parts.count == 3, let hp = UInt16(parts[1]), let gp = UInt32(parts[2]) {
        return PortForward(host: parts[0], hostPort: hp, guestPort: gp)
    }
    throw NSError(domain: "CLI", code: 3, userInfo: [NSLocalizedDescriptionKey: "Invalid --port-forward spec: \(spec)"])
}

private func runCapabilityCheck() {
    #if arch(arm64)
    let arch = "arm64"
    #elseif arch(x86_64)
    let arch = "x86_64"
    #else
    let arch = "unknown"
    #endif
    let info: [String: Any] = [
        "ok": true,
        "version": "1.0.1",
        "arch": arch,
        "minCpus": VZVirtualMachineConfiguration.minimumAllowedCPUCount,
        "maxCpus": VZVirtualMachineConfiguration.maximumAllowedCPUCount,
        "minMemoryMB": Int(VZVirtualMachineConfiguration.minimumAllowedMemorySize / (1024 * 1024)),
        "maxMemoryMB": Int(VZVirtualMachineConfiguration.maximumAllowedMemorySize / (1024 * 1024)),
    ]
    if let data = try? JSONSerialization.data(withJSONObject: info),
       let text = String(data: data, encoding: .utf8) {
        print(text)
    }
    exit(0)
}

// Ignore SIGPIPE globally so closed client sockets never kill the hypervisor process.
signal(SIGPIPE, SIG_IGN)

var options = VMOptions()
let args = Array(CommandLine.arguments.dropFirst())
var i = 0
while i < args.count {
    let arg = args[i]
    switch arg {
    case "--help", "-h":
        printUsage()
        exit(0)
    case "--version":
        print("dsh-botvm 1.0.1")
        exit(0)
    case "--check":
        runCapabilityCheck()
    case "--kernel":
        i += 1; options.kernelPath = i < args.count ? args[i] : ""
    case "--initrd":
        i += 1; options.initrdPath = i < args.count ? args[i] : ""
    case "--rootfs":
        i += 1; options.rootfsPath = i < args.count ? args[i] : ""
    case "--cmdline":
        i += 1; options.cmdline = i < args.count ? args[i] : options.cmdline
    case "--cpus":
        i += 1; options.cpus = Int(i < args.count ? args[i] : "2") ?? 2
    case "--memory-mb":
        i += 1; options.memoryMB = UInt64(i < args.count ? args[i] : "2048") ?? 2048
    case "--idle-memory-mb":
        i += 1; options.idleMemoryMB = UInt64(i < args.count ? args[i] : "512") ?? 512
    case "--console-log":
        i += 1; options.consoleLogPath = i < args.count ? args[i] : ""
    case "--pid-file":
        i += 1; options.pidFilePath = i < args.count ? args[i] : ""
    case "--mount":
        i += 1
        guard i < args.count else { exit(2) }
        do {
            options.mounts.append(try parseMount(args[i]))
        } catch {
            emitEvent("error", ["message": error.localizedDescription])
            exit(2)
        }
    case "--port-forward":
        i += 1
        guard i < args.count else { exit(2) }
        do {
            options.portForwards.append(try parsePortForward(args[i]))
        } catch {
            emitEvent("error", ["message": error.localizedDescription])
            exit(2)
        }
    default:
        emitEvent("error", ["message": "Unknown argument: \(arg)"])
        exit(2)
    }
    i += 1
}

guard !options.kernelPath.isEmpty && !options.rootfsPath.isEmpty else {
    printUsage()
    exit(2)
}

let runner = VMRunner(options: options)

// Signal handling via DispatchSource (safe with Virtualization.framework)
let sigQueue = DispatchQueue(label: "dsh.botvm.signals")
signal(SIGTERM, SIG_IGN)
signal(SIGINT, SIG_IGN)
signal(SIGUSR1, SIG_IGN)
signal(SIGUSR2, SIG_IGN)

let termSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: sigQueue)
termSrc.setEventHandler { runner.stopGracefully(exitCode: 0) }
termSrc.resume()

let intSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: sigQueue)
intSrc.setEventHandler { runner.stopGracefully(exitCode: 0) }
intSrc.resume()

let usr1Src = DispatchSource.makeSignalSource(signal: SIGUSR1, queue: sigQueue)
usr1Src.setEventHandler { runner.shrinkMemory() }
usr1Src.resume()

let usr2Src = DispatchSource.makeSignalSource(signal: SIGUSR2, queue: sigQueue)
usr2Src.setEventHandler { runner.restoreMemory() }
usr2Src.resume()

do {
    try runner.start()
} catch {
    emitEvent("error", ["message": error.localizedDescription])
    exit(1)
}

dispatchMain()
