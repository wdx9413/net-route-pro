import Foundation

@main struct Check {
    static func main() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at:dir) }
        let file = dir.appendingPathComponent("profile.yaml")
        try Data("proxies: [{name: Local, type: socks5, server: 127.0.0.1, port: 19000}]".utf8).write(to:file)
        try Data("REJECT ads.test".utf8).write(to:dir.appendingPathComponent("rules.txt"))
        let names = try Route.names(file)
        precondition(names == ["Local"])
        var path = Array(dir.path.utf8CString)
        var fds = [Int32](repeating:-1,count:2)
        precondition(socketpair(AF_UNIX,SOCK_DGRAM,0,&fds)==0)
        defer { close(fds[0]) }
        for family in [AF_INET, AF_INET6] {
            let packet = Data([1,2,3,4])
            precondition(Route.sendPacket(fds[0], packet, UInt32(family)) == 8)
            var bytes = [UInt8](repeating: 0,count: 8)
            precondition(recv(fds[1], &bytes, 8, 0) == 8)
            precondition(bytes == [0,0,0,UInt8(family),1,2,3,4])
        }
        precondition(NRStart(&path,0,fds[1],-1)==0)
        NRStop()
        print("Swift / Go import and tunnel startup passed")
    }
}
