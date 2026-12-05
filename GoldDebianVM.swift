import Darwin
import Foundation
import Virtualization

/// Native Apple Virtualization.framework runner for Debian ARM64 VMs.
/// Zero Tart dependency: boots official Debian 13 ARM64 genericcloud disks
/// via VZEFIBootLoader and accepts the exact AF_UNIX SOCK_DGRAM --net-fd
/// filtered by packet_policy.py + gvproxy.

struct ShareSpec {
    let tag: String
    let path: String
    let readOnly: Bool
}

struct Options {
    var diskPath: String = ""
    var seedISOPath: String = ""
    var efiVarsPath: String = ""
    var machineIdPath: String = ""
    var readyFilePath: String = ""
    var macAddress: String = "52:54:00:12:34:56"
    var cpus: Int = 4
    var memoryMiB: Int = 4096
    var netFd: Int32 = -1
    var serialLogPath: String = ""
    var shares: [ShareSpec] = []
}

func parseShare(_ raw: String) -> ShareSpec? {
    guard let firstColon = raw.firstIndex(of: ":"),
          let lastColon = raw.lastIndex(of: ":"),
          firstColon < lastColon else {
        return nil
    }
    let tag = String(raw[..<firstColon])
    let path = String(raw[raw.index(after: firstColon)..<lastColon])
    let mode = String(raw[raw.index(after: lastColon)...])
    guard !tag.isEmpty, tag.count <= 36, !path.isEmpty, mode == "ro" || mode == "rw" else {
        return nil
    }
    return ShareSpec(tag: tag, path: path, readOnly: mode == "ro")
}

func parseArgs() -> Options {
    var opts = Options()
    let args = CommandLine.arguments
    var i = 1
    while i < args.count {
        let a = args[i]
        func nextVal() -> String {
            guard i + 1 < args.count else {
                fputs("[GoldDebianVM] Missing value for \(a)\n", stderr)
                exit(2)
            }
            i += 1
            return args[i]
        }
        switch a {
        case "--disk": opts.diskPath = nextVal()
        case "--seed-iso": opts.seedISOPath = nextVal()
        case "--efi-vars": opts.efiVarsPath = nextVal()
        case "--machine-id": opts.machineIdPath = nextVal()
        case "--ready-file": opts.readyFilePath = nextVal()
        case "--mac": opts.macAddress = nextVal()
        case "--cpus":
            guard let v = Int(nextVal()), v > 0 else {
                fputs("[GoldDebianVM] Invalid --cpus\n", stderr)
                exit(2)
            }
            opts.cpus = v
        case "--memory-mib":
            guard let v = Int(nextVal()), v >= 512 else {
                fputs("[GoldDebianVM] Invalid --memory-mib\n", stderr)
                exit(2)
            }
            opts.memoryMiB = v
        case "--net-fd":
            guard let v = Int32(nextVal()), v >= 0 else {
                fputs("[GoldDebianVM] Invalid --net-fd\n", stderr)
                exit(2)
            }
            opts.netFd = v
        case "--serial-log": opts.serialLogPath = nextVal()
        case "--share":
            let raw = nextVal()
            guard let spec = parseShare(raw) else {
                fputs("[GoldDebianVM] Invalid --share (expected tag:path:ro|rw)\n", stderr)
                exit(2)
            }
            opts.shares.append(spec)
        default:
            fputs("[GoldDebianVM] Unknown arg: \(a)\n", stderr)
            exit(2)
        }
        i += 1
    }
    guard !opts.diskPath.isEmpty, !opts.efiVarsPath.isEmpty else {
        fputs("Usage: GoldDebianVM --disk <raw> --efi-vars <bin> [--seed-iso <iso>] [--machine-id <bin>] [--net-fd <fd>] [--share tag:path:ro|rw]\n", stderr)
        exit(2)
    }
    return opts
}

final class VMDelegate: NSObject, VZVirtualMachineDelegate {
    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        fputs("[GoldDebianVM] Guest stopped cleanly.\n", stderr)
        exit(0)
    }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        fputs("[GoldDebianVM] Stopped with error: \(error.localizedDescription)\n", stderr)
        exit(1)
    }
}

// Ignore SIGUSR2 immediately at startup so an early graceful-shutdown signal never kills the helper.
signal(SIGUSR2, SIG_IGN)
let opts = parseArgs()

do {
    let config = VZVirtualMachineConfiguration()
    config.cpuCount = max(VZVirtualMachineConfiguration.minimumAllowedCPUCount,
                          min(opts.cpus, VZVirtualMachineConfiguration.maximumAllowedCPUCount))
    let memBytes = UInt64(opts.memoryMiB) * 1024 * 1024
    config.memorySize = max(VZVirtualMachineConfiguration.minimumAllowedMemorySize,
                            min(memBytes, VZVirtualMachineConfiguration.maximumAllowedMemorySize))

    // Generic ARM64 platform with per-VM persistent machine identifier + UEFI BootLoader.
    let platform = VZGenericPlatformConfiguration()
    if !opts.machineIdPath.isEmpty {
        let midURL = URL(fileURLWithPath: opts.machineIdPath)
        if FileManager.default.fileExists(atPath: opts.machineIdPath) {
            let data = try Data(contentsOf: midURL)
            guard let identifier = VZGenericMachineIdentifier(dataRepresentation: data) else {
                fputs("[GoldDebianVM] Invalid machine-id data\n", stderr)
                exit(2)
            }
            platform.machineIdentifier = identifier
        } else {
            let identifier = VZGenericMachineIdentifier()
            try identifier.dataRepresentation.write(to: midURL, options: .atomic)
            platform.machineIdentifier = identifier
        }
    }
    config.platform = platform

    let efiURL = URL(fileURLWithPath: opts.efiVarsPath)
    let efiStore: VZEFIVariableStore
    if FileManager.default.fileExists(atPath: opts.efiVarsPath) {
        efiStore = VZEFIVariableStore(url: efiURL)
    } else {
        efiStore = try VZEFIVariableStore(creatingVariableStoreAt: efiURL, options: .allowOverwrite)
    }
    let bootLoader = VZEFIBootLoader()
    bootLoader.variableStore = efiStore
    config.bootLoader = bootLoader

    // Storage: main raw disk + optional read-only cloud-init seed ISO.
    var storages: [VZStorageDeviceConfiguration] = []
    let mainDisk = try VZDiskImageStorageDeviceAttachment(url: URL(fileURLWithPath: opts.diskPath), readOnly: false)
    storages.append(VZVirtioBlockDeviceConfiguration(attachment: mainDisk))
    if !opts.seedISOPath.isEmpty {
        let seedAtt = try VZDiskImageStorageDeviceAttachment(url: URL(fileURLWithPath: opts.seedISOPath), readOnly: true)
        storages.append(VZVirtioBlockDeviceConfiguration(attachment: seedAtt))
    }
    config.storageDevices = storages

    // Network: attach isolated AF_UNIX SOCK_DGRAM fd from debian_launcher / PacketPolicy + gvproxy.
    if opts.netFd >= 0 {
        let netDev = VZVirtioNetworkDeviceConfiguration()
        guard let mac = VZMACAddress(string: opts.macAddress) else {
            fputs("[GoldDebianVM] Invalid MAC address\n", stderr)
            exit(2)
        }
        netDev.macAddress = mac
        let fh = FileHandle(fileDescriptor: opts.netFd, closeOnDealloc: false)
        netDev.attachment = VZFileHandleNetworkDeviceAttachment(fileHandle: fh)
        config.networkDevices = [netDev]
    }

    // VirtioFS shares (strictly explicit, honoring readOnly).
    var fsDevices: [VZDirectorySharingDeviceConfiguration] = []
    for s in opts.shares {
        let sharedDir = VZSharedDirectory(url: URL(fileURLWithPath: s.path), readOnly: s.readOnly)
        let singleShare = VZSingleDirectoryShare(directory: sharedDir)
        let fsDev = VZVirtioFileSystemDeviceConfiguration(tag: s.tag)
        fsDev.share = singleShare
        fsDevices.append(fsDev)
    }
    config.directorySharingDevices = fsDevices

    // Serial console output (to private log file via bounded draining Pipe, or stdout).
    let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
    let readPipe = Pipe()
    let serialMaxBytes = 8 * 1024 * 1024
    let serialOutputPipe: Pipe?
    let writeFH: FileHandle
    if !opts.serialLogPath.isEmpty {
        let outPipe = Pipe()
        serialOutputPipe = outPipe
        writeFH = outPipe.fileHandleForWriting
        let logFD = Darwin.open(opts.serialLogPath, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o600)
        guard logFD >= 0 else {
            fputs("[GoldDebianVM] Failed to open serial log (errno=\(errno))\n", stderr)
            exit(2)
        }
        let pipeReadHandle = outPipe.fileHandleForReading
        let pipeReadFD = pipeReadHandle.fileDescriptor
        let capNotice = Array("\n[GoldDebianVM] serial.log reached 8 MiB cap; draining and discarding further output.\n".utf8)
        let contentLimit = max(0, serialMaxBytes - capNotice.count)
        DispatchQueue(label: "gold.debian.serial-drain", qos: .utility).async {
            var written = 0
            var capReached = false
            var buffer = [UInt8](repeating: 0, count: 16384)

            func writeAll(_ bytes: UnsafeRawPointer, count: Int) -> Bool {
                var offset = 0
                while offset < count {
                    let w = Darwin.write(logFD, bytes.advanced(by: offset), count - offset)
                    if w > 0 {
                        offset += w
                    } else if w < 0 && errno == EINTR {
                        continue
                    } else {
                        return false
                    }
                }
                return true
            }

            defer {
                Darwin.close(logFD)
                try? pipeReadHandle.close()
            }

            while true {
                let n = Darwin.read(pipeReadFD, &buffer, buffer.count)
                if n > 0 {
                    if !capReached {
                        let remaining = contentLimit - written
                        if remaining > 0 {
                            let toWrite = min(n, remaining)
                            let ok = buffer.withUnsafeBytes { raw -> Bool in
                                guard let base = raw.baseAddress else { return false }
                                return writeAll(base, count: toWrite)
                            }
                            if ok {
                                written += toWrite
                            } else {
                                capReached = true
                            }
                        }
                        if !capReached && (n > remaining || written >= contentLimit) {
                            capReached = true
                            capNotice.withUnsafeBytes { raw in
                                if let base = raw.baseAddress, raw.count > 0 {
                                    _ = writeAll(base, count: raw.count)
                                }
                            }
                        }
                    }
                    // After hitting the 8 MiB cap, always keep draining and discarding pipe data
                    // so the 64 KiB pipe buffer never fills and blocks guest /dev/hvc0 writes.
                } else if n == 0 {
                    break
                } else if errno == EINTR {
                    continue
                } else {
                    break
                }
            }
        }
    } else {
        serialOutputPipe = nil
        writeFH = FileHandle.standardOutput
    }
    _ = serialOutputPipe
    serial.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: readPipe.fileHandleForReading,
                                                         fileHandleForWriting: writeFH)
    config.serialPorts = [serial]
    config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    config.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]

    try config.validate()

    let vm = VZVirtualMachine(configuration: config)
    let delegate = VMDelegate()
    vm.delegate = delegate

    var forceStopRequested = false
    func requestGracefulShutdown() {
        fputs("[GoldDebianVM] SIGUSR2 received, sending ACPI shutdown request (no forced kill)...\n", stderr)
        do {
            try vm.requestStop()
        } catch {
            fputs("[GoldDebianVM] ACPI requestStop error: \(error.localizedDescription)\n", stderr)
        }
    }

    func forceStopVM(_ reason: String) {
        if forceStopRequested {
            return
        }
        forceStopRequested = true
        fputs("[GoldDebianVM] \(reason), stopping VM...\n", stderr)
        // Exit non-zero (143) on forced stop so only genuine guestDidStop() returns exit code 0!
        vm.stop { _ in exit(143) }
    }

    let sigUsr2 = DispatchSource.makeSignalSource(signal: SIGUSR2, queue: .main)
    sigUsr2.setEventHandler { requestGracefulShutdown() }
    sigUsr2.resume()

    signal(SIGTERM, SIG_IGN)
    let sigTerm = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
    sigTerm.setEventHandler { forceStopVM("SIGTERM received") }
    sigTerm.resume()

    signal(SIGINT, SIG_IGN)
    let sigInt = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
    sigInt.setEventHandler { forceStopVM("SIGINT received") }
    sigInt.resume()

    let startTs = Date()
    vm.start { result in
        switch result {
        case .success:
            let ms = Int(Date().timeIntervalSince(startTs) * 1000)
            fputs("[GoldDebianVM] VM started via VZEFIBootLoader in \(ms) ms (zero Tart).\n", stderr)
            if !opts.readyFilePath.isEmpty {
                FileManager.default.createFile(
                    atPath: opts.readyFilePath,
                    contents: Data("READY\n".utf8),
                    attributes: [.posixPermissions: 0o600]
                )
            }
        case .failure(let err):
            fputs("[GoldDebianVM] Failed to start VM: \(err.localizedDescription)\n", stderr)
            exit(1)
        }
    }

    RunLoop.main.run()
} catch {
    fputs("[GoldDebianVM] Setup error: \(error.localizedDescription)\n", stderr)
    exit(1)
}
