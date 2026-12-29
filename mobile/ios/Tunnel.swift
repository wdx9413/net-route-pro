import NetworkExtension

@objc(PacketTunnelProvider)
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let queue = DispatchQueue(label:"io.viaswitch.tunnel")
    private var reader: DispatchSourceRead?
    private var writer: DispatchSourceWrite?
    private var buffer = [UInt8](repeating: 0, count: 65540)
    private var socketFD: Int32 = -1
    override func startTunnel(options: [String:NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = 1400
        let v4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.252"])
        v4.includedRoutes = [.default()]
        settings.ipv4Settings = v4
        let v6 = NEIPv6Settings(addresses: ["fdfe:dcba:9876::1"], networkPrefixLengths: [126])
        v6.includedRoutes = [.default()]
        settings.ipv6Settings = v6
        settings.dnsSettings = NEDNSSettings(servers: ["198.18.0.2"])
        setTunnelNetworkSettings(settings) { error in
            if let error { completionHandler(error); return }
            self.queue.async {
                do { try self.openBridge(); completionHandler(nil) }
                catch { completionHandler(error) }
            }
        }
    }
    private func openBridge() throws {
        guard let profile = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
              let index = profile["node"] as? Int, let generation = profile["generation"] as? Data,
              try Route.generation() == generation else { throw Route.Failure.invalid }
        var path = Array(try Route.directory().path.utf8CString)
        var fds = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0 else { throw Route.Failure.invalid }
        let fd = fds[0]
        guard fcntl(fd,F_SETFL,O_NONBLOCK) == 0, VSStart(&path,Int32(index),fds[1],Int32(profile["backup"] as? Int ?? -1)) == 0 else {
            close(fd); close(fds[1]); throw Route.Failure.invalid
        }
        socketFD = fd
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setCancelHandler { close(fd) }
        source.setEventHandler { [weak self] in
            guard let self else { return }
            var packets: [Data] = [], families: [NSNumber] = []
            for _ in 0..<32 {
                let count = self.buffer.withUnsafeMutableBytes { recv(fd, $0.baseAddress, $0.count, 0) }
                if count <= 4 { break }
                families.append(NSNumber(value: self.buffer[3]))
                packets.append(Data(self.buffer[4..<count]))
            }
            if !packets.isEmpty { self.packetFlow.writePackets(packets,withProtocols: families) }
        }
        reader = source
        source.resume()
        pump(fd)
    }
    private func pump(_ fd: Int32) {
        let source = reader
        packetFlow.readPackets { [weak self] packets, families in
            guard let self else { return }
            self.queue.async {
                guard self.socketFD == fd, self.reader as AnyObject? === source as AnyObject? else { return }
                self.forward(fd, packets, families, from: 0)
            }
        }
    }
    // Keep at most one packetFlow batch pending when the core is busy.
    private func forward(_ fd: Int32, _ packets: [Data], _ families: [NSNumber], from start: Int) {
        for i in start..<packets.count {
            let sent = Route.sendPacket(fd, packets[i], families[i].uint32Value)
            if sent < 0 && (errno == EAGAIN || errno == ENOBUFS || errno == EINTR) {
                let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
                writer = source
                source.setEventHandler { [weak self] in
                    guard let self, self.socketFD == fd, self.writer != nil else { return }
                    self.writer?.cancel()
                    self.writer = nil
                    self.forward(fd, packets, families, from: i)
                }
                source.resume()
                return
            }
            if sent != packets[i].count + 4 {
                cancelTunnelWithError(Route.Failure.invalid)
                return
            }
        }
        pump(fd)
    }
    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            if self.socketFD >= 0 {
                self.writer?.cancel()
                self.writer = nil
                self.reader?.cancel()
                self.reader = nil
                self.socketFD = -1
                VSStop()
            }
            completionHandler()
        }
    }
}
