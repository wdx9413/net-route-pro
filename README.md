# Net Route Pro

**已经在用公司 VPN，也可以按网站分流。** 让公司内网跟随系统路由和分域 DNS，Google、ChatGPT、Claude 走指定节点，国内网站直连。浏览器、终端和桌面应用共用一张规则表。

Net Route Pro 使用 Mihomo 的 System TUN 接管流量。公司 VPN 是否可以同时使用，取决于它下发的路由、DNS 和组织的安全策略。

**[下载 Windows x64 版](https://github.com/wdx9413/net-route-pro/releases/latest/download/NetRoutePro-Setup.exe) · [下载 Mac 版（Apple 芯片）](https://github.com/wdx9413/net-route-pro/releases/latest/download/NetRoutePro-darwin-arm64.dmg)**　[版本说明](https://github.com/wdx9413/net-route-pro/releases/latest) · [SHA-256 校验文件](https://github.com/wdx9413/net-route-pro/releases/latest/download/SHA256SUMS)

两个版本都内置 Python、Mihomo 和地理数据库。请自备有权使用的订阅或节点。截图使用示例数据，演示节点无法连接外网。

![Net Route Pro 规则列表，左侧为导航和 TUN 开关，右侧按优先级显示匹配条件和出口](screenshots/rules.png)

[安装与升级](#安装与升级) · [首次连接](#首次连接) · [和公司 VPN 一起用](#和公司-vpn-一起用) · [配置分流规则](#配置分流规则) · [日常使用](#日常使用) · [故障排查](#故障排查)

## 安装与升级

| 系统 | 安装步骤 |
| --- | --- |
| Windows x64 | 运行 `NetRoutePro-Setup.exe`，按提示授权。安装后从桌面或开始菜单打开。需要 Microsoft Edge WebView2 Runtime。 |
| macOS（Apple 芯片） | 打开 DMG，将 Net Route Pro 拖入「应用程序」，从「应用程序」启动。 |

**升级时**先在窗口或托盘里选择「完全退出」，等网络恢复后再覆盖安装。无需先卸载。升级会保留你的订阅和自定义规则。v0.7.0 为未改过的默认规则补上分类，并在没有冲突时补齐「私网 IP」和「SSH 22 端口直连」。

Windows 安装包没有发布者数字签名。Mac 应用只有本地签名，未经 Apple 公证。若系统提示无法验证开发者，请先[核对下载文件](#校验下载文件)，阅读 [Apple 安全说明](https://support.apple.com/zh-cn/102445)，确认信任来源后再决定是否打开。若提示恶意软件或文件损坏，请停止安装。

## 首次连接

### 1. 导入订阅

首次使用时，直接把订阅配到 **通用外网**，预置规则就能使用你的节点。

- **有 HTTPS 链接**　打开「外部订阅」，在「通用外网」点「编辑订阅」，填入地址，保存后点「更新缓存」。地址应返回带 `proxies` 的 Clash / Mihomo YAML。想增加第二个来源，点「添加订阅」，填写名称和地址即可。
- **有本地文件**　点「导入订阅」，保留「替换 · 通用外网（primary）」，选择「本地 YAML 文件」，打开 UTF-8 编码的 `.yaml` 或 `.yml`，点击「预览导入」再确认。
- **有配置文本或节点链接**　点「导入订阅」，选择「粘贴 YAML」或「粘贴节点链接」。支持每行一条 `vless://`、`trojan://`、`ss://` 链接，以及 VLESS + REALITY + Vision 节点。

| 添加订阅链接 | 导入本地 YAML 文件 |
| --- | --- |
| ![添加外部订阅窗口，输入名称和 HTTPS 链接](screenshots/link.png) | ![导入订阅窗口，选择本地 YAML 文件并预览](screenshots/import.png) |

### 2. 选择出口

打开「出口管理 → 代理出口」，编辑「通用外网」。选择订阅来源，在「出口分组或节点」选定线路。如果选择手动分组，再选组内节点，点击「保存」。新建订阅后也需要在这里为出口选择来源。

<img src="screenshots/select.png" width="510" alt="在通用外网出口中选择订阅、手动分组和组内节点">

### 3. 开启 TUN 并检查连接

1. 停止其他正在接管系统流量的 TUN 或系统代理。点击「校验配置」，确保配置能被内核读取。
2. 点击左下角「开启 TUN」。首次安装网络服务需要管理员授权。
3. 访问一个配置了代理规则的网站。打开「日志记录 → 连接」，对照目标、命中规则和出口链，确认实际使用了所选节点。

**保存后如何生效？** 代理运行时点击「应用」，新连接才会使用新规则。已建立的连接会保留。代理停止时，下次启动直接使用。修改网卡、DNS 或更新地理数据库后，请停止并重新开启 TUN。

## 和公司 VPN 一起用

假设公司内网是 `corp.example.com` 和 `10.20.0.0/16`，你还想让外部开发工具走自己的订阅。

1. 先连接公司 VPN，确认系统本身能访问内网。请把下方示例替换成单位允许使用的实际域名和网段。
2. 在「规则列表 → 添加规则」中填入公司域名后缀和 IP 网段，出口选 **跟随系统网络（含 VPN）**。保存后，把它移到普通直连和代理规则前面。
3. 开启 TUN 或点击「应用」。分别访问内网站点和外部站点，在「日志记录 → 连接」检查出口。只有系统交给 VPN 的目标才走 VPN，其余流量继续匹配各自的规则。

「私网 IP」和「SSH 22 端口直连」默认跟随系统网络。端口规则匹配所有目标端口为 22 的连接。若系统把目标交给 VPN，连接也会走 VPN。其他 SSH 端口可在该行补充。

「跟随系统网络」使用系统的路由与分域 DNS。若公司要求全隧道或禁止同时使用其他接管工具，请遵守公司规定。安装包不含任何公司的专用地址。

## 配置分流规则

**订阅提供节点，出口选择线路，规则决定流量使用哪个出口。** 规则从上到下匹配，第一条命中就生效。同一行可以同时填写域名、网段、GEOSITE 和 GEOIP，任一条件命中即可。如果还填了目标端口，端口也要匹配。

| 公司内网跟随系统 VPN | 中国域名和 IP 放在同一条规则 |
| --- | --- |
| ![公司内网示例，域名后缀和网段共同指向跟随系统网络出口](screenshots/vpn.png) | ![编辑「国内 .cn 直连」规则，域名后缀、GEOSITE 和 GEOIP 均为 cn](screenshots/geo.png) |

### 默认规则里有哪些分类？

默认共有 11 条规则。下面六条在保留原有域名清单的同时增加分类，展开匹配项即可查看。

| 规则 | GEOSITE 域名集合 | GEOIP 地址集合 | 默认出口 |
| --- | --- | --- | --- |
| google | `google`、`youtube` | `google`，仅匹配已有 IP | 通用外网 |
| 苹果 | `apple`、`icloud` | — | 国内直连 |
| claude | `anthropic` | — | 通用外网 |
| gpt | `openai` | — | 通用外网 |
| 常用外网 | `geolocation-!cn` | — | 通用外网 |
| 国内 .cn 直连 | `cn`，另保留域名后缀 `cn` | `cn` | 国内直连 |

`geolocation-!cn` 是库中收录的非中国域名集合，覆盖范围比原有外网清单更广。它无法涵盖所有境外网站。要缩小范围，在该行编辑或清空分类即可。数据库随包提供，域名和 IP 的归类以本机库为准。

### 其余流量走哪里？

在规则末尾编辑 **兜底全局规则**。新安装默认直连。想让未匹配流量走代理，先确保内网、局域网和需要直连的站点在前面有对应规则，再把兜底改为「通用外网」。

如果希望 OpenAI 固定走节点 A，其余未匹配流量走节点 B，在「出口管理」用同一订阅建两个代理出口。把「gpt」规则指向 A，再把兜底出口指向 B。以后改兜底不会更改前面的规则。

### 导入已有分流规则

- 若 YAML 已有这些分流规则，可在导入时勾选「同时导入分流规则和兜底出口」，预览后直接确认，无需重复添加。导入的规则排在原有自定义规则之前。末尾的 `MATCH` 会修改兜底。取消勾选则只导入节点和显式成员分组。
- 支持 `DOMAIN`、`DOMAIN-SUFFIX`、`IP-CIDR`、`IP-CIDR6`、`DST-PORT`、`GEOIP`、`GEOSITE` 和末尾的 `MATCH`。订阅中的监听端口、控制器和 TUN 设置不会覆盖本机设置。预览遇到不支持的分流规则时，可以先只导入节点和分组。

## 日常使用

| 操作 | 在哪里做 |
| --- | --- |
| 换节点或测速 | 「外部订阅 → 分组与节点」可筛选和手动测速。切换节点请到「出口管理」。本机将自动测速、故障切换和负载均衡组按固定选择组使用，默认使用首个成员。 |
| 刷新订阅 | HTTPS 来源点击「更新缓存」，以后只刷新节点和分组。定时更新默认关闭。本地文件和分享链接有变化时点「重新导入」。 |
| 更新地理库 | 「出口管理 → 网络与更新设置 → 更新地理数据库」。内置库可离线使用，只在手动更新时联网检查，校验通过后下次启动代理生效。 |
| 使用公司 VPN | 将相应规则指向「跟随系统网络（含 VPN）」。系统路由和分域 DNS 决定哪些目标交给 VPN。 |
| 检查网络 | 「网络检测」默认只读本机记录。开启 TUN 后点击「检测一次」，才会向百度、微信公众平台和 Google 各发一次 HTTPS HEAD 请求。 |
| 关闭应用 | 关闭窗口会保留托盘或菜单栏图标。要停止代理并恢复网络，请点「完全退出」。「登录时打开」只启动应用。 |

## 故障排查

- **导入后无法启动**　确认「通用外网」已选中有效节点。若另建了订阅，请检查原有规则和兜底是否还在引用空出口。文件和粘贴内容连同请求信息不得超过 256,000 字节，较大的 YAML 可使用可信的 HTTPS 订阅地址。
- **修改规则后仍走旧线路**　点击「应用」，重新建立连接。在「日志记录 → 连接」检查是否有更靠前的规则已经命中。
- **异常退出后无法联网**　先停止 TUN，退出其他代理，在应用空闲时点击「恢复网络」。请保留恢复记录。Windows 后台网络服务可在窗口退出后继续运行，覆盖安装时由安装器处理。

配置与缓存保存在 Windows 的 `%USERPROFILE%\.net-route-pro\` 或 macOS 的 `~/.net-route-pro/`。缓存中含节点凭据。[反馈问题](https://github.com/wdx9413/net-route-pro/issues)时请遮挡订阅地址、节点信息、账号和日志中的敏感内容。

## 校验下载文件

把安装包与 [SHA256SUMS](https://github.com/wdx9413/net-route-pro/releases/latest/download/SHA256SUMS) 放在同一目录。执行对应命令，核对文件名和 SHA-256。校验值用于验证下载内容，无法证明发布者身份。

Windows PowerShell

```powershell
Get-FileHash .\NetRoutePro-Setup.exe -Algorithm SHA256
Get-Content .\SHA256SUMS
```

macOS 终端

```sh
shasum -a 256 NetRoutePro-darwin-arm64.dmg
cat SHA256SUMS
```

## 卸载与许可

卸载前关闭「登录时打开」并完全退出。Windows 从「设置 → 应用」卸载。Mac 若已安装后台服务，先在终端执行 `sudo launchctl bootout system/io.netroute.pro.network`，确认成功后，再移除应用、`/Library/LaunchDaemons/io.netroute.pro.network.plist` 和 `/Library/Application Support/NetRouteProService`。用户配置目录可单独备份或删除。

网络内核使用 [Mihomo v1.19.29](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.29)，地理数据库来自 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)。对应许可和来源说明随安装包提供。
