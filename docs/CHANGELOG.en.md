# Changelog

[English overview](README.en.md) · [简体中文](CHANGELOG.md)

Entries are in reverse release order. For the current approval and redaction rules, see the [switch guide](vrp.md#命令审批) and the [operator guide](guide.zh-CN.md#给本对话授权), both in Chinese.

## 0.1.12-rc.16

- One package supports DeepSeek Harness 0.3.0-rc.5 and 0.4.0-alpha.1. Stop the host and back up both host and plugin data before upgrading. Keep separate data directories for parallel installations. Restore backups to roll back. See the [compatibility notes in Chinese](compatibility.md).
- Version 0.3.0-rc.5 displays a single workspace directory. Version 0.4.0-alpha.1 searches the main and additional directories of each workspace’s default environment. Workspace identifiers distinguish matching names or paths. The plugin rechecks the selection before saving.
- Existing identifier-based bindings remain in place. Only unarchived conversations belonging to exactly one workspace may use its bindings. Legacy path migration checks main directories only. Ambiguous matches and conflicting identifiers require owner confirmation.
- All 13 tools provide typed arguments for Programmatic Tool Calling (PTC) and retain full runtime validation. Owner authentication prefers `connection:authentication` and falls back to `connection.authentication` when the first service is unavailable.
- Huawei switch approval and output rules for running configuration queries remain as in 0.1.12-rc.15. Optional risk assessments continue to use the current conversation model.

## 0.1.12-rc.15

- Once a conversation has permission to connect, `display current-configuration` follows the same default approval rules as ordinary `display` queries on Huawei switches. Full, interface-specific and filtered reads, including recognized abbreviations, no longer prompt individually. Allow lists, deny lists, mandatory approvals and optional risk reviews still apply.
- The model and shared terminal receive [unredacted running configuration](vrp.md#当前配置的审批和脱敏). Audit and observation records omit the output. Saved configurations and other sensitive queries still require approval each time and return redacted output.

## 0.1.12-rc.14

- Once a conversation has permission to connect to a Huawei VRP (Versatile Routing Platform) switch, routine single-target `ping` and `tracert` commands run without a separate approval prompt by default. The audit log distinguishes diagnostics from queries.
- [Route tracing](vrp.md#路由跟踪) now accepts a source address, network instance, first and maximum hop counts, probes per hop, and timeout. Setting the maximum above 64 hops requires human approval every time. Allow lists, deny lists, mandatory approvals, and optional risk reviews still apply.

## 0.1.12-rc.13

- [Connectivity tests](vrp.md#连通性测试) now accept combinations of source address, network instance, outgoing interface, packet size, count, and timeout. Destination blocks still apply when options are added or reordered.

## 0.1.12-rc.12

- Each approved `display current-configuration` request now sends the original configuration output to the model and the shared terminal. The `| in` filter is supported. Audit and observation records omit the configuration body.
- Other sensitive queries still require approval for each request and return redacted output. See [configuration handling](vrp.md#当前配置的审批和脱敏).

## 0.1.12-rc.11

- After connection approval, routine `display` queries run without individual prompts by default. Users can check different interfaces and routes without saving approvals for every command. Sensitive queries still require human approval.

## 0.1.12-rc.10

- Added support for the full `display` command family and chained filters. The device validates subcommands and arguments. Allow lists can match the family with `display *`. Sensitive queries still require approval each time.

## 0.1.12-rc.9

- Added approved reads of the current configuration for a whole switch or a single interface. This version redacted the output while keeping addresses, interfaces, and topology visible. [0.1.12-rc.12](#0112-rc12) changed how approved reads return the output.

## 0.1.12-rc.8

- Expanded support for interface, transceiver, neighbor, link aggregation, route, and patch queries. Added single-stage output filters and improved handling of capitalization and spacing. The policy preview shows the exact command and approval requirements.

## 0.1.12-rc.7

- Added a [Huawei switch](vrp.md) terminal type with manual login, managed queries, automatic paging, and operator takeover. Existing hosts keep the default Linux Bash terminal.

## 0.1.12-rc.6

- The shared terminal now shows the latest command and the account that submitted it. The last 20 commands on the current connection remain available even if the remote program disables echo, clears the screen, or takes over the full screen.

## 0.1.12-rc.5

- Fixed a missing key binding when checking the input line under some administrator accounts and line editing modes. If the plugin cannot confirm the line is empty, it preserves the operator’s pending input and holds the command.

## 0.1.12-rc.4

- After switching to an administrator account and then to a service account, the assistant can still verify its identity, interact with a foreground program, or answer prompts line by line on the [same connection](dsh.md#同一连接中切换账号并交互).

## 0.1.12-rc.3

- [Shared terminals](guide.zh-CN.md#人和对话共用终端) open in read-only mode. Operators can watch without interrupting the assistant, take control when needed, and hand it back afterward.

## 0.1.12-rc.2

- Added separate keyboard permissions for foreground applications. The assistant can [quit Vim](guide.zh-CN.md#在同一终端退出-vim) in the original task. Command exemptions do not grant keyboard access.

## 0.1.12-rc.1

- Added support for DSH (DeepSeek Harness) 0.3.0-rc.1 and approval notifications across conversations. Available tools follow the current workspace and the tools declared for that turn.
- Added native command execution, isolated interaction, and persistent account switching in shared Linux terminals. Improved workspace bindings and terminal layout.

## Earlier changes

- [Inventory providers](provider.md) can sync one environment at a time and resume interrupted imports. An environment can belong to multiple workspaces.
- Added rule-based exemptions, command exclusions, reuse of exact approvals within a conversation, and optional independent risk reviews. Mandatory approval rules take precedence.
- Fixed approval submissions in the embedded desktop console and improved compatibility with Bash startup scripts and read-only prompt settings.
