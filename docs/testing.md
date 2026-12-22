# 验证记录与上游文档

## 0.3.3 离线验收

在 Linux x86_64 上使用 Python 3.12.14、PyYAML 6.0.3、MCP 1.29.0、Pillow 13.0.0、ReportLab 4.4.9、OpenSSL 3.5.7、Node.js 24.22.3 和 curl 8.14.1（HTTP/2）。复用下方 unittest 和 demo 命令。完整测试需要 Linux 文件系统语义、硬链接、符号链接、OpenSSL 和本地回环访问。Windows 本地使用时应单独核对文件 ACL。

原有 104 项保留，调整了空白机、防火墙规则、APT 输出和 MCP 权限相关的测试前提与断言。新增 28 项离线回归，覆盖文件同步与发布中断、撤回重试、保留救援改动、归属不明的软件包、陈旧预览、状态漂移、回包和私密交付。新增测试见 `tests/test_regressions.py`。这些测试使用临时目录和命令替身，不表示真实设备、云平台、系统包、服务、客户端或上游内核已通过验收。

## 0.3.2 离线复测（历史记录）

在 Linux 和 Python 3.12 下执行。测试时使用 PyYAML 6.0.3、MCP Python SDK 1.29.0、Pillow 13.0.0、ReportLab 4.4.10。请在虚拟环境中运行，并准备 OpenSSL、Node.js 和支持 HTTP/2 的 curl。缺少部分依赖时，相应测试可能跳过。

```bash
python -m pip install -r requirements-mcp.txt
python -m unittest discover -s tests -v
python ezvps.py demo
```

本版运行 104 项，全部通过，没有跳过。在原有 96 项基础上增加 8 项，覆盖登录保护的三种状态与异常预检、备份大小及读取失败、首次导入的等待提示。示例使用保留地址，不能连接真实服务。验证时还用 ZXing 解码了示例二维码，与同目录的 v2rayN 文本比对。复核时须先移除文本末尾一个 LF，二维码只编码链接本身。

| 覆盖内容 | 验证方式 |
|---|---|
| UFW 原厂布局 | 使用 UFW 0.36.2 的无 END 标记模板，IPv4 307 字节、IPv6 107 字节。覆盖只读预检、完整配置、核对端口、撤回和失败恢复。还保留已管理的双标记用例 |
| 分流与输出 | 从 0.3.0 压缩包独立提取基准摘要，锁定 631 条规则及顺序、八份 demo 和二维码。守卫覆盖私有网段、非域名标识和无效字段。不同依赖版本可能改变序列化字节，复现时使用上列版本 |
| 主机保护 | 在临时目录内对文件进行真实读写，模拟服务器命令、软件包和系统服务。检查 UFW 启停和开机状态、双协议规则、SSH 端口复查、Fail2ban、BBR 部分失败及恢复、改动检测 |
| Agent 引导 | 检查首次连接顺序、识别码核对、单一入口、文档链接和图示 |
| 增删用户、原主用户保护、0.1.0 状态兼容、跨端口独立凭证 | 临时文件系统，检查撤销后的配置和未受影响用户 |
| 升级失败、损坏配置、重启失败、中断恢复、文件被手动修改 | 模拟下载、系统服务、端口和系统参数，核对实际文件与回退状态 |
| 按账号统计 | 本机真实 HTTP/2 请求，测试服务给出固定字节计数，检查协议与解析 |
| 客户端输出、IPv6、离线规则、分流顺序 | 解析文件、核对节点字段及规则优先级 |
| 本机导入 | 回环 HTTP 测试，检查访问限制、超时和单次下载 |
| MCP | 本机 stdio 会话，加上模拟 SSH 边界的授权测试，检查过期预览、重复提交与只读权限 |

## 有可信内核后再做的检查

```bash
python tests/verify_binaries.py --sing-box /path/to/sing-box --mihomo /path/to/mihomo
```

这条命令在临时目录生成测试身份，检查基础配置、添加用户后的客户端文件和撤销后的服务端配置。默认使用离线版规则，执行 sing-box check 和 mihomo -t，不连接真实 VPS。命令失败时只输出安全摘要。

- 加 `--online` 允许检查引用社区规则的配置，可能触发外部下载。
- 加 `--mmdb /path/to/Country.mmdb` 向临时工作目录提供旧版内核需要的本地数据库。
- 加 `--stats` 会短暂启动带统计功能的 sing-box 和本机测试服务，只监听回环地址。上行 1 MiB、下行 2 MiB，要求两项统计均与实际载荷相差不超过 10%。这是本机 HTTP 入站测试，仍需单独验证真实 VLESS 入口。

据项目维护者的验收记录，0.3.1 已于 2026 年 12 月 21 日在临时空白机完成安装、系统保护、回环探测、外部代理及撤回后的字节比对。0.3.2 仅做了离线复测。主机命令使用替身，UFW 的配置文件实际读写并在撤回后比较原始字节。BBR 覆盖自动加载成功和不可用时跳过两种模拟结果，尚未验证实际 EC2 内核。本次环境没有上述两个可执行文件，二进制检查尚未执行。未登录云账户，未在真实主机上执行 APT 安装、UFW、Fail2ban、sysctl 或服务撤回。MCP SDK 初始化时依赖库会提示 lifespan 字段的类型解析警告，本次 stdio 测试均通过。新版真实升级与回退、双栈公网连通、实际每用户流量、客户端导入及移动 Agent 接入仍需实测。尤其是一体化 Shadowrocket 文件，若应用不识别其中的节点，请用扫码加分离版配置的流程。

## 参考

- [sing-box 官方软件包来源](https://sing-box.sagernet.org/en/docs/installation/package-manager/) · [VLESS 入站](https://sing-box.sagernet.org/en/docs/configuration/inbound/vless/) · [TLS 与 REALITY](https://sing-box.sagernet.org/en/docs/configuration/shared/tls/)
- [路由规则](https://sing-box.sagernet.org/en/docs/configuration/route/rule/) · [规则动作](https://sing-box.sagernet.org/en/docs/configuration/route/rule_action/) · [本地规则集](https://sing-box.sagernet.org/en/docs/configuration/rule-set/) · [SOCKS 出站](https://sing-box.sagernet.org/en/docs/configuration/outbound/socks/)
- [Mihomo VLESS](https://wiki.metacubex.one/config/proxies/vless/) · [路由规则](https://wiki.metacubex.one/config/rules/) · [Clash Verge Rev 配置导入](https://www.clashverge.dev/guide/profile.html) · [FlClash](https://github.com/concord-net/FlClash) · [Shadowrocket 社区手册](https://github.com/LOWERTOP/Shadowrocket/wiki)
- [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) · [OpenSSH 已知主机校验](https://manpages.ubuntu.com/manpages/noble/man5/ssh_config.5.html) · [systemd 执行与凭证](https://manpages.ubuntu.com/manpages/noble/man5/systemd.exec.5.html)
- [V2Ray API](https://sing-box.sagernet.org/en/docs/configuration/experimental/v2ray-api/) · [Surge VLESS](https://manual.nssurge.com/policies/vless.html) · [Loyalsoldier clash-rules](https://github.com/Loyalsoldier/clash-rules) · [surge-rules](https://github.com/Loyalsoldier/surge-rules)

- [Ubuntu 防火墙](https://ubuntu.com/os/docs/latest/how-to/security/firewalls/) · [Fail2ban 配置](https://manpages.debian.org/trixie/fail2ban/jail.conf.5.en.html) · [Fail2ban 客户端](https://manpages.debian.org/trixie/fail2ban/fail2ban-client.1.en.html) · [内核 TCP 参数](https://docs.kernel.org/networking/ip-sysctl.html)
- [原厂 IPv4 模板](https://sources.debian.org/src/ufw/0.36.2-9/conf/user.rules/) · [原厂 IPv6 模板](https://sources.debian.org/src/ufw/0.36.2-9/conf/user6.rules/) · [Linux 拥塞控制注册和按需加载](https://codebrowser.dev/linux/linux/net/ipv4/tcp_cong.c.html)
