# DSH Environment Manager · Shared SSH terminals

[简体中文](../README.md) · **English**  |  [Quick start](#quick-start) · [Switches](#troubleshoot-a-huawei-switch) · [Guide (中文)](guide.zh-CN.md)

**DSH Environment Manager** is a DeepSeek Harness plugin for managing Linux hosts and Huawei switches from one console. You can log in yourself or authorize an AI assistant to run commands on your behalf.

- **Organize hosts and credentials.** Group hosts and accounts by environment, store credentials in an encrypted vault, and choose which environments each workspace can see.
- **Share a terminal.** Follow the assistant’s work in a Secure Shell (SSH) terminal. Take control when needed and hand back the same session.
- **Control and review access.** Grant host access per conversation, decide which commands to allow, block, or send for approval, and review the audit log.

## Investigate checkout timeouts together

Try this request in a workspace linked to your test environment.

> Connect to `api-01` in the test environment. Check the last six lines of `logs/checkout.log` for timeouts. Leave the configuration untouched.

![The assistant reads the checkout log. An operator takes control, changes directories and hands back the session. The assistant filters the log for timeouts.](images/terminal-handoff.en.gif)

Both 504 responses came from `pay-02`. Watch the prompt change from `~` to `~/logs` as the operator takes control and changes directories. When the assistant resumes, it can filter the log in that same directory without reconnecting.

> These recordings show the plugin’s Chinese interface with English captions. A script calls the assistant tools. Linux commands run in an isolated local session with sample logs, and a test server simulates the switch.

## Open the terminal behind a conversation

Open **Authorization Center → Session connections** (授权中心 → 会话连接). Find the conversation and select **Open shared terminal** (打开共享终端).

![The session list shows the conversation, host, active account and connection status.](images/sessions.png)

| What you want to do | How it works |
| --- | --- |
| Follow the investigation | The terminal opens read-only. Scroll, copy output, or use **History** (查看记录) to see the last 20 assistant commands. |
| Check something yourself | Select **Take control** (接管输入). The assistant can no longer send commands or keystrokes. Running processes continue. |
| Resume the investigation | Wait for the prompt, select **Hand back to AI** (交还 AI), and tell the assistant what to check next. Handing back control never replays a command. |

To work on your own, use **Assets → Hosts → Connect** (环境资产 → 主机清单 → 连接) to open a separate terminal.

## Troubleshoot a Huawei switch

Set the host’s terminal type to **Huawei VRP** (Versatile Routing Platform). To find an inactive port, ask the assistant to list the interfaces and filter for `down`.

```text
display interface brief
display interface brief | include down
```

![The assistant identifies port 25GE1/0/3 and requests its configuration. The operator reviews the command and allows unredacted output once.](images/switch-check.en.gif)

Only `25GE1/0/3` is down. Limit the next request to this interface to see its description and virtual local area network (VLAN) assignment.

```text
display current-configuration interface 25GE1/0/3
```

**Check the scope before approving.** Every current-configuration query requires human approval, even with a filter. **Return original output once** (仅本次返回原文) sends **unredacted configuration** to the assistant’s model and the shared terminal. It may contain credentials or encrypted values. Other sensitive queries still require individual approval and return redacted output.

After connection approval, routine `display` queries and ordinary single-target `ping` and `tracert` diagnostics run without a separate prompt by default. Command policies still apply. Take control to change the switch configuration. See the [switch policy guide in Chinese](vrp.md#命令审批).

## Quick start

### 1. Install into your DSH instance

Run these commands from the plugin source directory. They build the package locally and install it into the `web` profile. For the desktop app, start it once, install or repair its `dsh` command from the app menu, quit the app completely, and use `desktop` instead of `web` in a fresh shell.

**Windows · PowerShell**

```powershell
$package = npm pack --silent
dsh plugin --profile web add (Resolve-Path $package).Path
```

**Linux · Bash**

```sh
package=$(npm pack --silent)
dsh plugin --profile web add "$PWD/$package"
```

Restart that DSH instance, refresh the page, and open **Environment Manager** (环境管理) in the sidebar. Shared Linux terminals require Bash on the remote host. The default Linux backend also requires Python 3.9+ and libssh2 1.10+ on the DSH host. The Windows backend includes its SSH client.

### 2. Add a host and choose which workspaces can see it

![The inventory shows environments, terminal types, login status, and actions for connecting and verifying a host key.](images/inventory.png)

1. Under **Assets** (环境资产), add an environment and a host. Enter the address, terminal type and login account. Configure credentials in the plugin and keep them out of chat.
2. In **Hosts** (主机清单), choose **Connect** (连接). Verify the fingerprint through a separate trusted channel before accepting it. If a pinned key changes, the plugin stops before sending credentials.
3. Under **Environments and workspaces** (环境与工作区), select the environment, check the workspaces, then choose **Check and save** (检查并保存) and confirm. Ask the assistant to list available hosts in a linked workspace. Access to a particular account still depends on the host’s authorization settings.

## Further reading

The detailed guides are in Chinese.

- [Switch accounts](guide.zh-CN.md#在当前终端切换账号) · [Transfer files](guide.zh-CN.md#文件与凭据) · [Exit Vim in the original terminal](guide.zh-CN.md#在同一终端退出-vim)
- [Grant access](guide.zh-CN.md#给本对话授权) · [Revoke access and close idle sessions](guide.zh-CN.md#授权撤销和连接期限)
- [DSH integration](dsh.md) · [Import hosts from another plugin](provider.md)

## Changelog

**0.1.12-rc.14** adds source address, network instance and hop options for route tracing. Routine single-target diagnostics now skip individual prompts by default. An explicit maximum above 64 hops still requires approval every time.

[Read the full changelog](CHANGELOG.en.md)
