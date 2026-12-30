# ViaSwitch Pro 手机端

## Android 上手

Android 安装包适用于 Android 9 及以上的 ARM64 手机，仅在 Android 15 ARM64 模拟器验证过。安装前将 APK 和 Release 中的 `SHA256SUMS` 放在一起，在电脑上运行 `grep ViaSwitchPro-arm64.apk SHA256SUMS | shasum -a 256 -c -`。核对通过后把 APK 传到手机，按系统提示安装。

1. 粘贴可信的 HTTPS Clash 订阅地址，点「检查并导入」，也可以从本机选择 YAML 文件。没有订阅时可展开「还没有订阅？」查看第三方注册链接。链接含邀请码。注册后复制 Clash 订阅地址返回应用。导入失败时先检查是否拿到了注册网页或分享链接。
2. 可勾选「导入后测速选线」，也可导入后点「测速并选用」。最多检查前四个独立节点，两路并发，逐个连续测三次 HTTPS Google 204。单次超时 5 秒，一次失败就跳过。三次都成功才参与选择，先比较中位数，再比较最慢一次。全部失败则保留当前节点。
3. 选择节点，点「连接 VPN」，确认系统授权。已连接表示隧道启动成功，仍需打开目标网站检查节点是否可用。
4. 换节点或修改规则时，先点「断开」。选好后重新连接。

## 主线路偶尔失败怎么办

先断开，选择主节点 JP01，再把「备用节点」从「关闭」改为 JP02，重新连接。主备不能相同。备用节点跟随当前订阅，重新导入后需要重新选择。开启后核心每 5 分钟按需检查 Google 204 的可用性，新连接优先使用健康的主节点。两个节点均失败时继续尝试主节点，不会改为直连。已建立的连接需要重新发起。单个网站异常而 Google 204 正常时，可能不会切换。

## 手机分流

每行一条，从上到下取第一条匹配。域名包含子域名。可在目标后附加 TCP 或 UDP 和单个目标端口或端口范围。示例中内网 UDP 8000 到 9000 被拒绝，其他内网连接走直连，广告域名被拒绝，其他流量走选中节点。

```text
REJECT 192.168.0.0/16 UDP 8000-9000
DIRECT 192.168.0.0/16
REJECT ads.example.test
PROXY example.test
```

只导入 YAML 的 `proxies` 独立节点，文件上限 5 MB、最多 2000 项。跳过需要其他代理中转、要求关闭证书校验或无法解析的节点。支持的类型见 [解析代码](core/engine/engine.go)。不同服务商的参数需要分别实测。订阅中的分组、规则、监听端口和 DNS 不会接管手机。默认所有 PROXY 规则共用所选线路。也可以按域名指定独立出口，例如 `PROXY google.com | JP01 | JP02`，或用 `PROXY video.test TCP 443 | JP02` 固定走单个节点。请把 JP01 和 JP02 换成订阅中的完整名称。指定备用后会启用该组的健康检测，最多 32 组。名称含竖线时请用上方节点选择器。订阅换名后需同步修改，否则连接会失败。桌面端的应用进程匹配和地理分类尚未移植。

订阅文件含凭据，保存在应用私有目录或 Apple 共享容器。请勿分享。解析节点服务器地址可能使用 223.5.5.5 和 1.1.1.1，普通域名采用虚拟 IP，需上游解析时通过选中节点访问 Cloudflare DoH。

## 开发与验证

使用 Go 1.25、JDK 17、Android SDK 35 及对应 Build Tools。设置 ANDROID_HOME 后，在仓库根目录运行以下命令。Android 应用 ID 为 `io.viaswitch.pro`。自行签名时，请准备好 `release.p12` 和 `password`。脚本优先使用 `VIASWITCH_SIGN_DIR` 指定的绝对路径，其次查找仓库根目录下的 `private/signing/android/`，最后查找 `~/.via-switch-pro/signing/android/`。公开源码不含密钥。可用 `mobile/android/sign.sh --print-sign-dir` 确认目录。所选目录缺少文件时会停止，不会自动生成新密钥。请分别离线备份密钥和口令，后续覆盖安装需继续使用同一密钥。

```sh
(cd mobile/core && go test -tags with_gvisor ./...)
mobile/android/build.sh
mobile/android/sign.sh
```

Android 验收可用两个仅监听回环地址的模拟 HTTP CONNECT 代理，分别返回不同标记，用 adb reverse 映射端口。导入两个测试节点，在模拟器访问文档测试地址 192.0.2.1，确认切换后标记随之变化，断开后独立核心进程退出。

iPhone 端使用 SwiftUI 和 Network Extension。支持 HTTPS 地址和本地 YAML 文件。用 `mobile/ios/check.sh` 在 macOS 检查 Swift 类型、链接和模拟隧道。安装完整 Xcode 后分别运行 `ARCH=arm64 mobile/ios/build.sh iphonesimulator` 和 `ARCH=arm64 mobile/ios/build.sh iphoneos`。设备包还需要为应用和扩展配置 App Group、Packet Tunnel 权限和签名。模拟测试不能替代设备 VPN 验收。iPhone 端暂不分发。

[iPhone 检查](../.github/workflows/mobile.yml)独立验证编译和模拟器启动。公开仓的 Packages 工作流负责 Android、Windows 和 Mac 构建，正式安装包仅由 GitHub Actions 发布。Android 内置独立进程使用 [Mihomo](https://github.com/MetaCubeX/mihomo/tree/v1.19.29)，APK 内含其 [GPLv3 许可](https://github.com/MetaCubeX/mihomo/blob/v1.19.29/LICENSE)。对应源码和构建脚本见当前发布标签的 mobile 目录。
