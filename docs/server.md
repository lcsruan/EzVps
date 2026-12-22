# 新机部署和维护

## 适用范围

只使用用户独占的空白新机。首选 Ubuntu 24.04 LTS，也可选 Debian 12 或 Debian 13。系统需使用 systemd、Python 3、OpenSSH、OpenSSL、iproute2、procps、curl、APT 和可信根证书。需要公网 IPv4，登录与入口均使用相同的内外端口，至少 300 MiB 可用空间，软件包安装还需要额外空间。先准备服务商网页救援控制台。避免有其他业务、端口映射、自定义防火墙、容器网络或共享安全组的机器。

## Agent 命令顺序

先完成[首次连接](../AGENTS.md)。以下 `192.0.2.42` 是保留地址，换成当前新机的实际公网 IPv4。所有命令都使用同一组连接参数。登录账号默认 root，非 root 时加 `--user 用户名`，该账号需已有适用的免交互 sudo 权限。登录端口默认 22，其他端口每次都要带 `--ssh-port 实际端口`。专用密钥用 `--identity-file 私有路径`，已知主机文件用 `--known-hosts 私有路径`。仅本人交互终端支持 `--interactive`。

```bash
python ezvps.py demo
python ezvps.py plan --host 192.0.2.42
python ezvps.py inspect --host 192.0.2.42
```

普通 `demo` 在本地离线生成，附带 `--mihomo` 时仅把离线 YAML 交给指定程序。外部程序本身的联网行为不受本工具控制。`plan` 和 `inspect` 都会通过已验证的 SSH 连接只读检查实际系统，返回 `ID`、`VERSION_ID`、`os_supported` 和 `ufw_layout`。系统不在支持范围时直接退出并给出镜像选择提示。UFW 已安装时同时检查原厂或已管理的规则布局、IPv6 开关、开机状态和自定义脚本冲突。不支持时返回失败，写入前停止。UFW 缺失时标记 `pending_install`，安装后先检查再配置。`apply` 仍会重新检查。核对 `ssh_verified`、`firewall_conflicts`、`phase`、`ports_busy`、`missing` 和时间状态。新机首次部署时应没有现有服务或托管记录。用户看过计划并确认后再执行下列命令。同设备 Clash 导入时加 `--install`，只送文件时省略它。`probe` 和 `verify` 涉及外部测试请求，需用户同意。单独导出也要先收取写入私有文件的授权。

```bash
python ezvps.py apply --host 192.0.2.42 --install --confirm
python ezvps.py probe --confirm --host 192.0.2.42
```

启动后另开一次已核验的 SSH 连接确认仍能登录。客户端导入后，在运行客户端的电脑上执行 `python ezvps.py verify --confirm --host 192.0.2.42 --mixed-port 7897`。手机请按[客户端说明](clients.md)实测。重新生成托管用户的文件用 `python ezvps.py export --confirm --host 192.0.2.42`。默认输出到本机用户的 `~/.local/share/ezvps/exports/` 下新建的私有目录。指定 `--out` 时路径必须还不存在。

`inspect` 的 `fail2ban` 和 `plan` 的 `fail2ban_status` 表示当前状态。`absent` 表示登录保护通常会在部署时安装，`fail2ban_blocked=true` 时有残留配置或异常状态，须暂停核对。`inactive` 表示已安装但未运行，`active` 表示正在运行。`plan` 内的 `fail2ban` 仍是计划使用的参数。

## 会改变什么

- 固定主入口 443/TCP，可在首次部署的计划和安装中同时加 `--secondary 24443`。服务使用 sing-box、VLESS、REALITY 和 Vision。默认握手主机 www.cloudflare.com，必要时用 `--sni` 选择经核验的域名。入口凭证独立，服务端私钥只留在 VPS。客户端 Mixed 端口默认 7897。系统 DNS、SSH 配置、Swap 和内核版本不变。
- 首装与升级均使用临时的 SagerNet 签名 APT 源和固定 SHA256 公钥文件摘要。摘要来自所提供的 0.2.0 源码，本次未联网复核。若不一致则停止。只解出二进制，校验服务端配置后才启动服务。托管数据放在 `/opt/ezvps/`。systemd 单元使用动态用户和独立凭证。默认不借用其他安装的二进制。
- 系统缺少 UFW、Fail2ban 或 Python 的 systemd 绑定时，先通过系统 APT 源模拟安装。若计划升级或删除其他软件，则停止。分别记录计划和实际新增包。APT 的英文输出须能确认选中的新增包与计划相符，否则保留不确定的包，暂停并人工复核。系统软件源和 SagerNet 软件源相互独立。
- UFW 在配置空白规则前保存 IPv4、IPv6 规则文件、默认配置及启用状态。兼容含结束标记的空规则和原厂仅含起始标记的空规则。后一种以 COMMIT 为界，保留内置限速链，仅规范化工作副本。原始文件按字节备份，回退时校验摘要。遇到不明指令、重复或缺失的边界则停止。写入前再次核对登录端口，先放行实际 SSH，再加 443 和选定副入口，默认拒绝其他新入站与转发。规则覆盖两个地址族，不改变系统已有的回环、已建立连接及必要控制报文处理。新装发现已有用户规则会停止。主机端按端口向所有来源放行，须先确认云侧登录来源受限。启用后检查允许的端口与开机状态。仅启用 IPv4 监听时也会配置 UFW 的 IPv6 过滤。
- Fail2ban 使用 `/etc/fail2ban/jail.d/zz-ezvps.local`，绑定真实 SSH 端口，以 systemd 日志为来源。`maxretry = 3`、`findtime = 600`、`bantime = 86400`。10 分钟内失败 3 次可导致该来源被封 24 小时。检查配置并重启 Fail2ban，读取实际生效参数。不要多次试错。
- `bbr_available=false` 只表示当前没有注册 BBR。Linux 在写入默认拥塞控制时可能按需加载已安装的模块，具体取决于内核配置、权限与模块是否存在。工具不会安装模块或主动调用模块加载命令。先写 BBR，再设置 fq，逐项读回验证，均成功才持久化，写入 `/etc/sysctl.d/91-ezvps.conf`。不支持时恢复本次已经改动的值并在 `protection.bbr_fq` 报告 `skipped_unsupported`。发现同名持久化文件则保留它并报告 `skipped_existing_file`。若恢复失败，停止并报错。更改影响全机默认值，不保证现有连接或网卡队列立即变化。
- **云侧规则独立管理**。能够操作控制台的 Agent 在目标实例核对安全组、保留登录途径并按授权补齐服务入口。若控制台不可用，用户可在「实例 → 网络 → 防火墙或安全组 → 入站规则」选择 TCP 和 443。工具只管理主机，不会自行更改云账户，也不开放统计端口。

## 撤回与异常

```bash
python ezvps.py rollback --host 192.0.2.42 --confirm
```

这会停用所有托管入口、撤掉专用 jail 并恢复原 Fail2ban 服务状态，恢复 UFW 文件与启用状态、两个内核参数和原有持久化情况。只清除确认属于这次新增且模拟卸载不会牵连其他软件的包。不会清理系统日志、包缓存或已建立的历史记录。控制台新增的云规则、公钥由执行此次变更的 Agent 对照记录撤回。先确认备用登录途径，不能删除唯一的登录方式。

每次撤回都会在服务器的 `/opt/ezvps-retired-*` 下保留一个私有备份，目录权限为 `0700`。其中包括服务配置、sing-box 二进制和状态文件，可能还包含升级前的程序及防火墙原始文件。**备份含节点身份材料，不要外传或上传。**

`private_backup` 给出本次目录的完整路径，`backup_size` 显示实际磁盘占用。无法统计时省略大小，不影响撤回。确认不再需要后，可在服务器文件管理器中核对并手动删除这一个完整目录，不影响已恢复的系统。不要用通配符批量删除。

外部改动、备份损坏或依赖变化可能使撤回停止。检查 `inspect`、服务商控制台和报错，不要直接重装。普通安装异常会尝试自动撤回，成功时错误结果中的 `rollback` 对象提供备份摘要。若 `package_review_required=true`，请核对 APT 日志，勿直接批量卸载。掉电、强制终止和 SSH 中断可能留下 `installing` 或 `retiring` 状态。先核对实际文件和活动服务，再决定是否继续撤回。没有独立的断联自动救援保证。`recover` 只用于后续维护中未完成的文件变更。

## 日常管理

这些命令只管理 EzVps 自己创建的实例。下面的保留地址需要替换。重启会中断当前连接，统计也会从头开始。请把维护窗口告知其他已授权使用者。

### 给用户单独授权

```bash
python ezvps.py list-users --host 192.0.2.42
python ezvps.py add-user sam --host 192.0.2.42 --confirm
python ezvps.py export --confirm --host 192.0.2.42 --account sam
python ezvps.py revoke-user sam --host 192.0.2.42 --confirm
```

- `list-users` 仅列名字，可传 `--json`。默认账号 `owner` 不可撤销。名字使用小写英文字母开头，其余允许小写字母、数字、短横线和下划线，最多 32 位。
- `add-user` 为每个入口生成独立 UUID。所有用户共用该入口的 REALITY 服务端密钥，私钥始终保留在服务器上。使用不同账号的文件才能区分统计。可在添加时加 `--install`。若导出失败，先查名单，已存在就用 `export --confirm --account sam`。
- `revoke-user` 同时从所有托管入口删除该用户并重启。旧设备上的副本不会被远程删除。重新添加同名用户会生成新身份。
- 旧版单用户状态按已有入口读取。首次成功写入时，从现有入口核对并补齐名单。用户列表和统计端口保存在原有状态文件，UUID 留在服务端配置。若不同入口名单不一致或摘要变化，停止修改。

### 查看每个用户的上下行

```bash
python ezvps.py enable-stats --host 192.0.2.42 --confirm
python ezvps.py usage --host 192.0.2.42
python ezvps.py usage --host 192.0.2.42 --json
python ezvps.py disable-stats --host 192.0.2.42 --confirm
```

默认不启用。新装可用 `apply --stats`。需要带 V2Ray API 的 sing-box 构建以及支持 HTTP/2 的 curl。统计只监听 VPS 的 `127.0.0.1:10085`，用 `--stats-port 其他端口` 可在启用时更换。工具核对监听地址和进程归属。不要设置端口转发，也不要在不可信多人共享的系统启用，本机其他进程可接触该接口。

`usage` 不清零计数，以字节显示同一用户名的各入口合计，上行和下行均以用户为参照。时间从当前服务进程启动算起。用户变动、升级、启停统计、服务或机器重启都会重新计数。未开通、异常响应或无法查询会报错。没有持久计费账本，数值不包括全部线路开销，不用于结算。

### 升级与异常恢复

```bash
python ezvps.py upgrade --host 192.0.2.42 --confirm
python ezvps.py inspect --host 192.0.2.42
```

升级使用临时 SagerNet APT 源和原版固定的 GPG 公钥文件 SHA256，跳过本机旧包复用。密钥文件、签名、版本检查未通过即停止。摘要相同则无需重启，拒绝版本倒退。新二进制先对当前私有配置做 `check`。检查失败时旧文件没有被替换。通过后在同一文件系统为旧文件保留硬链接并保存原状态，原子替换后验证服务与监听。成功升级保留最近一份 `/opt/ezvps/sing-box.previous`。升级按需手动触发。

修改用户和统计配置也走同样的先校验、再替换流程。新服务启动失败时尝试恢复旧文件和状态并重新启动。若进程意外中断且 `inspect` 显示 `pending_change=true`，先检查目标、现有服务和磁盘，再运行下面的恢复命令。

```bash
python ezvps.py recover --host 192.0.2.42 --confirm
```

`recover` 只处理存在 `.change` 记录的未完成变更。文件被外部改动时保留现场。完整 `rollback` 则停用本项目所有入口与统计并保留私有备份。两者都会影响连接。初次安装被断电中断时需先核查安装阶段，不能依赖变更恢复命令。

### 选择双栈

计划与首次安装都可加 `--listen-v6 实际公网IPv6`。SSH 和默认交付仍用原公网 IPv4，需有双栈地址、iproute2、系统允许双栈监听，且所给 IPv6 已分配给该主机。不自动改 IPv6 开关，未通过检查则停止。启用后服务监听 IPv6 通配地址，**不只绑定指定的单个 IPv6**。启动后检查 IPv4 与 IPv6 回环。云侧 IPv6 入站权限和外部访问仍需单独检验。只向需要的客户端开放入口。新的 `ipv6/` 配置使用同一用户凭证和 IPv6 地址。`--ipv6` 只控制客户端，不会打开服务端双栈。旧部署不支持原地转换监听地址。

### 0.3.3 兼容范围

完整安装的 0.3.2 防火墙摘要可以读取。旧版未完成的防火墙事务、缺少状态摘要的旧维护日志和无法确认归属的同名升级备份会保留现场并停止。请先完成旧版维护核查，避免跨版本继续未完成事务。安装期间不要同时手工编辑主机配置或运行其他包管理任务。文件检查不能锁住外部程序。

### 遇到报错

| 错误代号 | 处理 |
|---|---|
| `existing_firewall_rules` | 已有规则，保留现场，不要为了通过检查删除原有规则。 |
| `firewall_changed_review` | 文件与上次记录不符。保留救援改动和备份，人工核对。 |
| `sudo_n_unavailable` | 核对受信账号的管理权限，切勿通过聊天传密码。 |
| `managed_service_unhealthy` | 核对服务状态和监听归属，暂停交付。 |
| `incomplete_install_review_or_rollback` | 核对安装或撤回阶段，不要重装。 |
| `no_pending_change` | 未发现维护日志，先用 inspect 检查实际阶段。 |
| `stale_review` | 目标状态不匹配，重新体检、预览和确认。 |
| `protection_changed` | 复核登录保护和内核参数，勿把文件生成当作保护正常。 |
| `port_in_use_no_changes` | 不停止原服务。换用空白新机。 |
| `managed_files_changed_review` | 旧文件摘要有变化，避免强制恢复或覆盖。 |
| `sagernet_key_fingerprint_mismatch` | 核实上游轮换公告，不关闭校验。 |
| `stats_not_enabled` | 没有开启统计。确认需要重启后再启用。 |
| `change_failed_previous_restored` | 已恢复旧版，检查配置和服务后再作决定。 |
| `recover_pending_change` | 人工核对未完成的变更，使用 `recover`。 |
| `server_changed_export_again` | 服务器已更新，修复本地环境后用指定账号重导出。 |
