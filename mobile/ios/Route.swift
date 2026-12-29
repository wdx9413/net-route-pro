import Foundation
import CryptoKit
import NetworkExtension

enum Route {
    static let group = "group.io.viaswitch.pro"
    static let tunnelID = "io.viaswitch.pro.tunnel"
    enum Failure: Error { case invalid }
    static func directory() throws -> URL {
        guard let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else { throw Failure.invalid }
        let folder = url.appendingPathComponent("Route", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }

    static func generation() throws -> Data {
        let data = try Data(contentsOf: directory().appendingPathComponent("profile.yaml"))
        return Data(SHA256.hash(data: data))
    }

    static func sendPacket(_ fd: Int32, _ packet: Data, _ protocolNumber: UInt32) -> Int {
        var family = protocolNumber.bigEndian
        return withUnsafeMutableBytes(of: &family) { header in
            packet.withUnsafeBytes { payload in
                var vectors = [iovec(iov_base: header.baseAddress, iov_len: 4),
                               iovec(iov_base: UnsafeMutableRawPointer(mutating: payload.baseAddress), iov_len: payload.count)]
                return writev(fd, &vectors, 2)
            }
        }
    }

    struct Sample: Decodable, Sendable { let index, median: Int }
    static func probe(_ file: URL) throws -> Sample {
        var path = Array(file.path.utf8CString)
        guard let json = VSProbe(&path) else { throw Failure.invalid }
        defer { free(json) }
        return try JSONDecoder().decode(Sample.self, from: Data(bytes: json, count: strlen(json)))
    }

    static func names(_ file: URL) throws -> [String] {
        var path = Array(file.path.utf8CString)
        guard let json = VSList(&path) else { throw Failure.invalid }
        defer { free(json) }
        return try JSONDecoder().decode([String].self, from: Data(bytes: json, count: strlen(json)))
    }
}
