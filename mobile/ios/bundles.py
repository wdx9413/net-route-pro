import plistlib
import sys
from pathlib import Path

app = Path(sys.argv[1])
info = dict(CFBundleIdentifier="io.netroute.pro", CFBundleExecutable="NetRoute",
            CFBundleName="Net Route Pro", CFBundlePackageType="APPL",
            CFBundleVersion="1", CFBundleShortVersionString="1.0", MinimumOSVersion="16.0",
            LSRequiresIPhoneOS=True, UIDeviceFamily=[1, 2])
(app/"Info.plist").write_bytes(plistlib.dumps(dict(info, UILaunchScreen={})))
info.update(CFBundleIdentifier="io.netroute.pro.tunnel", CFBundleExecutable="Tunnel",
            CFBundleName="Tunnel", CFBundlePackageType="XPC!",
            NSExtension=dict(NSExtensionPointIdentifier="com.apple.networkextension.packet-tunnel",
                             NSExtensionPrincipalClass="PacketTunnelProvider"))
(app/"PlugIns/Tunnel.appex/Info.plist").write_bytes(plistlib.dumps(info))
