# MCP 接入

使用现有 Agent 的本地 stdio 子进程。在用户信任的执行机安装 `requirements-mcp.txt`。示例只提供离线演示，替换为本机的绝对路径，Windows 路径可用正斜杠。

```json
{
  "mcpServers": {
    "ezvps": {
      "command": "/absolute/path/EzVps/.venv/bin/python",
      "args": ["/absolute/path/EzVps/ezvps.py", "serve"]
    }
  }
}
```

- 无主机时只注册 `ezvps_demo`。带 `serve --host YOUR_IP --ssh-port 22` 后增加 `ezvps_plan`、`ezvps_inspect`、`ezvps_list_users`、`ezvps_usage`。目标、账号和授权在本机固定。`export` 只为本工具管理的服务补发文件。`probe` 临时在远端回环地址启动测试进程，`verify` 会向外部测试网站发送请求。
- 部署前按 [AGENTS.md](../AGENTS.md) 核对主机。只用本机密钥或 ssh-agent。MCP 没有控制台登录、收取密码、任意命令执行或新增目标工具。宿主的安全表单和浏览器权限必须逐项确认。只支持远程 HTTP 工具的手机 Agent 无法直接使用这个本地 stdio 进程。
- `ezvps_plan` 和 `ezvps_inspect` 都会发起只读 SSH 检查。系统版本或 UFW 布局不支持时返回失败，部署预览不会签发可提交的计划编号。离线演示无需 SSH。
- 启动时授予单次操作权限后才注册 `ezvps_review` 和 `ezvps_commit`。先预览影响，用户核实并同意后，由宿主授权提交。预览绑定当时的安装状态与维护日志，提交时在主机锁内核对。状态已变时重新预览并确认。每次预览都会替换旧编号，检查失败也会使旧编号失效。提交一次即消耗授权，包括失败的提交。
- 编号只用于关联计划，不能验证是否为用户本人同意。宿主须对提交工具启用逐次确认。不要把写入授权留在自动重启的配置中。进程重新启动后会重新获得启动参数指定的授权。文件路径指向执行机，工具输出只给脱敏摘要。拥有本机文件或终端权限的其他工具仍能读取私密文件。

## 单次授权

将一行中的参数加到 `serve --host YOUR_IP` 后面。导入页仅适用于本机有 Clash 客户端的场景。非默认登录端口、可选副入口与统计开关也应在启动时固定。

| 启动参数 | 授权内容 |
|---|---|
| `--grant export` | 在执行机写入含凭据的文件，默认 owner，可加 `--account` |
| `--grant probe` | 在服务器启动临时进程并访问 example.org |
| `--grant verify` | 从服务器及客户端访问 api.ipify.org |
| `--grant apply --install` | 新机安装、配置标准保护并生成一次性导入页 |
| `--grant rollback` | 撤回该机全部 EzVps 入口及相关设置 |
| `--grant add-user --account sam` | 添加 sam，生成私有文件 |
| `--grant revoke-user --account sam` | 撤销 sam 在所有入口的访问 |
| `--grant enable-stats` | 开启本机统计并重启服务 |
| `--grant disable-stats` | 关闭统计并重启服务 |
| `--grant upgrade` | 升级托管的 sing-box |
| `--grant recover` | 尝试恢复上次未完成的维护变更 |

`--install` 只允许在 MCP 的 apply 和 add-user 授权会话中使用。重新打开现有文件的导入页用本地 CLI 的 `install`。跨设备请用私有传输。
