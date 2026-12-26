# tailscale-route

macOS 菜单栏分流工具，配合官方 Tailscale 客户端使用。通过 IP、CIDR 和域名清单选择哪些目标可以走物理网络。防直连保护开启后持续限制物理出口，节点失联、恢复或切换中继都不会自动放宽清单。

当前源码为 **b42**，后台协议 **83**。项目包含 SwiftUI 菜单程序、随包安装的特权后台、诊断工具和本机恢复脚本。与 Tailscale 官方项目无隶属关系。

## 工作方式

- **手动地址**支持 IPv4 地址和网段，例如 `192.0.2.25`、`198.51.100.0/24`。
- **普通域名**如 `example.com`，分别查询根域名和 `www`，管理对应的主机路由及 `/etc/hosts` 标记段。
- **整域规则**如 `*.example.com`，覆盖根域名和子域名。对应的 `/etc/resolver` 条目指向 `127.0.0.1:53535`。本机中转在核对响应及路由后返回 IPv4 答案，对 AAAA、HTTPS、SVCB 查询返回空答复。
- **防直连保护**允许清单内目标、局域网和必要的网络基础通信，并为 Tailscale 登录、协调、中继和节点传输保留例外。它不会替你选择出口节点。关闭保护或主动退出会解除本程序施加的限制。
- **分流 DNS** 仅处理授权的域名。公开版默认上游为 `223.6.6.6` 和 `180.76.76.76`，可在高级设置中修改。程序不替换 Wi-Fi DNS。分流查询使用常规 DNS，上游能够看到所查域名。

## 构建与测试

需要 macOS 13 或更高版本、Swift 6 工具链、Xcode 或命令行工具，运行 Python 测试还需要 Python 3。实际使用前先安装并登录官方 Tailscale 客户端，按需选择出口节点。

在普通用户拥有的工作目录中执行以下命令。构建和验包不会安装应用、创建账户或加载防火墙规则。

```sh
swift test
python3 -B Tests/dns_identity_offline.py
python3 -B Tests/recover_network_offline.py
scripts/build.sh
scripts/install.sh --verify-only
```

构建产物位于 `dist/guard-v83-b42/tailscale-route.app`。脚本默认使用本机临时签名。仓库只提供源码，未附开发者证书、预编译应用或公证安装包。

## 安装

请先阅读 [安装脚本](scripts/install.sh)。安装涉及管理员权限，建议在具备本机控制台访问和恢复条件的 Mac 上操作。已有版本请先通过菜单退出并完成网络清理。

```sh
sudo scripts/install.sh --install-only "$PWD/dist/guard-v83-b42/tailscale-route.app" --confirm-local-maintenance
open /Applications/tailscale-route.app
```

安装器核验应用签名和文件摘要，创建或验证无交互登录权限的本机账户 `_tsroute_dns`，测试降权并保留旧应用副本。使用普通用户启动菜单程序，按 macOS 提示允许后台服务运行。原先已启用的保护可能在启动后恢复。

## 权限与限制

1. 后台使用管理员权限维护路由、受管解析配置和 PF 规则。分流解析进程在创建上游套接字前降至专用 UID，重新核对配置，重新构造单个 A 或 AAAA 查询。优先使用 UDP，必要时对匹配的截断响应重试 TCP。身份核验失败不会改用 root 解析。
2. 保护开启时，配置的 DNS 地址只为专用 UID 保留物理口 UDP/TCP 53 例外。其他 UID 和无法识别身份的套接字均受限。避免让系统或其他服务依赖这些地址直连。PF 按套接字身份过滤，拥有完整管理权限的进程仍能改变系统策略。
3. 按 IP 路由会影响同一地址上的其他域名和端口。共享 CDN、现有连接、其他网络过滤器以及启动和换网期间的行为需要在目标机器验证。应用保护生效或网络边界变化时可能清理全局 PF 连接状态，已有连接可能短暂中断。
4. 可选的拒绝日志含网络元数据。公开报告问题前请移除地址、域名、主机名、账户信息以及诊断日志中的个人数据。

## 退出与应急恢复

日常选择菜单中的 **退出并恢复网络**。若菜单不能正常工作，可从仓库根目录运行 `scripts/recover-network.sh`，也可使用 [recover-network.command](recover-network.command)。以后台的最终恢复结果为准。

后台不可用且本项目的规则仍在阻断网络时，先检查 [本机应急脚本](scripts/recover-owned-pf.sh)。`scripts/recover-network.sh --local-pf-only` 只处理本项目的 PF 规则并暂停后台，路由和 DNS 可能仍需清理。确认恢复后，按 [解除应急暂停脚本](scripts/resume-after-recovery.sh) 的条件执行。不要通过关闭全局 PF 或清空全部规则来恢复。

## 许可证

[MIT](LICENSE)
