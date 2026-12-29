"""Compile a small local routing policy into a Mihomo configuration."""

import argparse
import json
import subprocess
import sys
from . import subscriptions as imports
from . import compiler
from . import bootstrap
from . import core_manager
from . import portable
from pathlib import Path


def read_nodes(path):
    return imports.subscription(Path(path).read_bytes())["proxies"]


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ['trace-http']:
        from .http_trace import main as trace_http
        return trace_http(argv[1:])
    if argv == ["migrate-data"]:
        from . import migration, paths
        try:
            root = paths.source_root()
            if root is None:
                raise ValueError("该命令仅用于源码目录的旧数据迁移")
            print("数据已迁移：" + str(migration.migrate(root)))
            return 0
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            print("迁移未完成：" + str(exc), file=sys.stderr)
            return 1
    try:
        return _main(argv)
    except ValueError as exc:
        from .policy import Error as PolicyError
        if isinstance(exc, PolicyError):
            print("启动失败：" + str(exc), file=sys.stderr)
            return 1
        print("启动失败：配置或数据目录不可用，请检查配置文件和数据目录。", file=sys.stderr)
        return 1


def _main(argv=None):
    from . import policy
    parser = argparse.ArgumentParser(prog="via-switch", description="via-switch：本机代理、规则与 DNS 分流", epilog="旧数据迁移：./via-switch migrate-data（先停止 Web 和 TUN，恢复 DNS）")
    parser.add_argument("command", nargs="?", default="start", choices=["fetch", "update", "nodes", "render", "check", "doctor", "start", "recover", "web", "status", "apply", "export-mobile", "export-shadowrocket", "init", "core-install"])
    parser.add_argument("--config", default=bootstrap.default_config())
    parser.add_argument("--subscription-file", default=None)
    parser.add_argument("--interface", help="Wi-Fi 接口，如 en0")
    parser.add_argument("--corporate-dns", nargs="+", help="公司 DNS IP 列表")
    parser.add_argument("--output", default="mihomo.json")
    parser.add_argument("--runtime-dir", default=None)
    parser.add_argument("--port", type=int, default=17880)
    parser.add_argument("--retries", type=int, default=3, choices=range(0, 11))
    parser.add_argument("--archive", help="core-install 使用固定版本的官方离线压缩包")
    args = parser.parse_args(argv)
    args.runtime_dir = args.runtime_dir or str(Path(args.config).resolve().parent / "runtime")
    try:
        if args.command in ("init", "core-install"):
            return bootstrap.run(args)
        from . import network_runtime
        if args.command == "recover":
            network_runtime.recover(args.runtime_dir)
            print("DNS 已恢复")
            return 0
        config = json.loads(Path(args.config).read_text(encoding="utf-8"))
        if isinstance(config.get("rules"), list) and isinstance(config.get("subscriptions"), list) or args.command in ("web", "status", "apply"):
            from . import commands
            return commands.run(args)
        root = Path(args.config).resolve().parent
        subscription_path = Path(args.subscription_file) if args.subscription_file else root / config["subscription"]["cache"]
        if args.command in ("fetch", "update"):
            source = dict(config["subscription"])
            source["cache"] = str(subscription_path.resolve())
            try:
                imports.update(source, root)
                print(json.dumps({"kind": "subscription", "updated": True}, ensure_ascii=False))
                return 0
            except (ValueError, OSError) as exc:
                print(json.dumps({"kind": "subscription", "updated": False, "error": type(exc).__name__, "http_status": getattr(exc, "code", None), "old_cache_preserved": True}))
                return 1
        if args.command == "doctor":
            interface, servers = network_runtime.discover(config)
            print(json.dumps({"interface": interface, "corporate_dns": servers}, ensure_ascii=False))
            return 0
        data = imports.subscription(subscription_path.read_bytes())
        nodes = data["proxies"]
        if args.command == "nodes":
            print(json.dumps({"nodes": [node["name"] for node in nodes], "groups": [{"name": g["name"], "type": g["type"], "members": g["proxies"]} for g in data["proxy-groups"]]}, ensure_ascii=False, indent=2))
            return 0
        if args.interface:
            config["network"]["interface"] = args.interface
        if args.corporate_dns:
            config["dns"]["corporate_servers"] = args.corporate_dns
        interface, servers = network_runtime.discover(config)
        result = compiler.compile_config(config, nodes, interface, servers, data["proxy-groups"])
        if args.command == "start":
            config["mihomo"]["binary"] = core_manager.resolve(config["mihomo"]["binary"], root)
            network_runtime.run(config, result, args.runtime_dir)
            return 0
        output = Path(args.output)
        # Exclusive creation prevents overwriting a working configuration or following a symlink.
        with portable.exclusive(output) as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
        if args.command == "check":
            completed = subprocess.run([core_manager.resolve(config["mihomo"]["binary"], root), "-t", "-d", str(output.resolve().parent), "-f", str(output.resolve())], capture_output=True, timeout=30)
            if completed.returncode:
                raise ValueError("Mihomo 配置校验失败；输出可能含节点凭据，未打印")
        print("配置已生成" if args.command == "render" else "Mihomo 配置校验通过")
        return 0
    except policy.Error as exc:
        print("失败：" + str(exc), file=sys.stderr)
        return 1
    except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired):
        print("失败：请检查配置、节点名称、Wi-Fi 接口、公司 DNS 和输出路径（输出文件须不存在）。", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
