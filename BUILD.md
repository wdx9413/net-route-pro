# 从公开源码构建

检出 Release 对应的 Git 标签，在仓库根目录运行以下命令。下载地址和摘要来自当前标签，构建不读取个人订阅或本机路由配置。

## Windows x64 和 Mac Apple Silicon

使用 Python 3.11 和独立虚拟环境。Windows 需先安装 NSIS，macOS 需命令行开发工具。

```sh
python -m pip install -r desktop/build-requirements.txt
python scripts/package_pro.py --fetch
python -B scripts/build_desktop.py
```

产物位于 `dist/`。第一步安装构建依赖。第二步检查发布清单，下载并校验 Mihomo 与地理数据。如果 GitHub API 提示匿名请求限流，可以为下载步骤设置只读的 GITHUB_TOKEN。改动源码后可直接运行第三步进行本地开发构建。正式构建使用未经修改的标签。例行测试可在设置环境变量 `PYTHONPATH=backend` 后运行 `python -m unittest discover -s tests/backend`。

## Android ARM64 和 iPhone

见[手机构建说明](mobile/README.md)。GitHub Actions 在分支构建中为 Android 生成临时测试签名，每次密钥不同。测试包和正式包不能相互覆盖，卸载会清除配置。正式标签触发三端重新构建，独立作业使用正式证书签署 APK 并核对指纹。自行签名的包不能直接覆盖官方签名包。iPhone 仅验证编译和模拟器启动，未提供安装包。

## 许可和来源

本项目自有源码按 [GPL-3.0](LICENSE) 发布。第三方代码和数据保留其各自许可。桌面使用 [Mihomo 官方构建及对应源码](data/cores/NOTICE)，[地理数据和上游来源](backend/via_switch/assets/GEO-NOTICE.txt)随版本固定。移动端的 Go 核心、平台桥接代码和构建脚本在 [mobile](mobile/) 下，依赖版本与校验值见 [go.mod](mobile/core/go.mod) 和 [go.sum](mobile/core/go.sum)。在 mobile/core 目录执行 `go mod download`、`go mod verify` 可下载并校验依赖源码。安装包不包含开发者的签名私钥。

`source.json` 用于核对标签内源码和资源的一致性。清单与代码一同发布，校验成功不能独立证明发布者身份。
