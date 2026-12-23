# 资产来源插件接入指南

DSH（DeepSeek Harness）环境管理插件接收已登记来源的资产清单。上游维护地址、主机类型和登录账号，可按资产声明终端类型。管理员在环境管理插件中维护环境范围、凭据关联、主机密钥指纹和会话授权，也可以为单台主机指定本地终端类型。

## 逐环境接入（0.1.11-rc.11）

新版使用统一的来源登记服务。每个来源实例有稳定标识，可关联多个目标环境。环境管理插件提供注册辅助函数，双方通过 Cordis 的生命周期自动接入。管理员在“插件接入”选择已连接的来源及允许写入的环境。新版来源无需填写 `providerServices`（旧版服务映射）。同一宿主中请为不同实例使用不同的来源标识。

### 来源端注册

`registerInventorySource`（登记资产来源）从环境管理插件的 `./provider` 子路径导入。环境管理插件作为来源插件的宿主对等依赖安装。下面的 `findMapping`（查询本地环境映射）和 `fetchAllPages`（采集全部分页）由来源插件提供。

```js
import {registerInventorySource} from 'dsh-environment-manager/provider';

export function connectInventory(ctx, findMapping, fetchAllPages) {
  let sink;
  registerInventorySource(ctx, 'private-cloud', {
    name: '私有云资源插件',
    attachEnvironmentSink(next) {
      sink = next;
      return () => { if (sink === next) sink = undefined; };
    },
    mappingVersion(envId) {
      return findMapping(envId)?.version ?? null;
    },
    async collectInventory({envId, signal, mappingVersion}) {
      const mapping = findMapping(envId);
      if (!mapping || mapping.version !== mappingVersion) {
        throw Object.assign(new Error('采集范围已变化'), {code: 'MAPPING_MISSING'});
      }
      const hosts = await fetchAllPages(mapping, signal);
      return {complete: true, hosts};
    }
  });
  return () => sink;
}
```

`attachEnvironmentSink`（接收同步接口）在连接和重载时调用，返回解绑函数。仅主动推送的插件只需实现该方法。支持管理页面拉取时，同时实现 `collectInventory`（读取目标清单）和同步的 `mappingVersion`（当前环境采集范围版本）。后者应是快速的本地查询，返回稳定、非空的字符串，最大 200 字符。未配置返回空值。修改账号、区域、筛选器或其他采集范围时更换版本。采集方法只返回清单；管理端确认预览后统一写入。来源在断开、取消、超时时应响应 `signal`（取消信号）。`timeoutMs`（采集超时毫秒数）默认为 120000。

### 上游推送与下拉列表

1. 调用 `await sink.listImportTargets()`（读取可用目标）。每项含 `source/sourceName`（来源标识和显示名称）、`envId/envName`（环境标识和名称）、`base`（该目标的基准标记）、`version`（成功提交的逐环境版本）和 `mappingVersion`（采集配置版本）。目录只列当前接收器已获准的环境。在采集前读取并保存所选行。
2. 一次只采集一个环境。每个新任务生成并持久保存一个 `requestId`（请求编号）。接下来可以继续选择同一来源下的另一个环境。时间戳、环境名称、其他环境的修订号均不适合作为任务标识。
3. 调用 `previewImport`（预览变更）。`append`（追加或更新）保留缺失主机；`replace`（完整替换）要求 `complete: true`（采集完整）；`clear`（清空该来源在该环境的本地资产）传空数组。每次请求最多 10000 台主机、清单约 5 MiB（Mebibyte，二进制兆字节）。主机字段参见下方清单样例，行内环境可省略或填同一个目标。
4. 展示回执中的新增、更新、移除、未变化及 `changes`（逐主机变更），用户确认后持原 `ticket`（预览凭据）提交。取消预览使用 `cancelImport`。预览有效期为 15 分钟。需要清空时同样先预览影响，再确认提交。
5. 保存结果后可逐个处理其他环境。待核实的任务和失败提示按来源、环境与请求编号保存。来源侧负责持久保存自己的待办任务，以便自己的进程重启后继续查询。

```js
const targets = await sink.listImportTargets();
const selected = targets.find(row => row.envId === selectedEnvId);
if (!selected) throw new Error('目标环境已失效，请刷新目录');
const requestId = crypto.randomUUID(); // 发起方在发送前保存此编号
const {envId, base, mappingVersion} = selected;
const preview = await sink.previewImport({
  envId, base, mappingVersion, requestId, mode: 'replace', complete: true, hosts
});
// 展示 preview.changes；用户确认后
const receipt = await sink.commitImport({envId, requestId, ticket: preview.ticket});
// 断连或响应丢失时使用原编号
const status = await sink.getImportResult({envId, requestId});
```

### 来源和管理端的失败契约

异常的 `inventoryError`（结构化导入错误）包含 `code`（稳定错误代号）、`source/envId/requestId`（作用范围与请求）、`stage`（阶段）、`owner`（责任方）、`writeState`（写入状态）、`retryable`（能否重试）及 `nextAction`（恢复动作）。云端限流可带 `retryAfterMs`（建议等待毫秒数）。回执状态以查询结果为准。

| 场景及代号 | 调用方处理 |
|---|---|
| TARGET_UNAVAILABLE（环境已失效或权限撤销） | 刷新目录重新选择。其他环境独立。 |
| SOURCE_OFFLINE / PUSH_ONLY（来源离线／仅推送） | 重新连接来源或从来源插件主动发起。 |
| MAPPING_MISSING / SOURCE_AUTH（映射缺失／云端认证失败） | 修复该环境配置再采集。来源抛出带对应代号的异常。 |
| SOURCE_LIMIT / COLLECTION_FAILED / COLLECTION_TIMEOUT（限流／采集失败／超时） | 明确可重试的限流与暂时采集失败在同一次采集时限内最多重试两次。等待超过 5 秒交给调用方；超时可以重新发起本环境采集。 |
| INCOMPLETE / INVALID_INVENTORY（清单不完整／记录无效） | 管理端保留原清单。来源必须正确区分分页失败和完整采集零台。零台完整替换会预览全部移除。 |
| STALE_TARGET（目标或映射发生变化） | 作废旧预览。刷新基准标记，涉及映射时重新采集，展示新差异。 |
| PREVIEW_CLOSED / UNKNOWN_PREVIEW / REQUEST_CONFLICT（预览已关闭／无有效预览／编号与内容冲突） | 查询原请求；新操作使用新编号。同编号同内容可取回原回执。 |
| WRITE_FAILED / RESULT_UNKNOWN（明确写入失败／结果待核实）或网络断开 | 先查询原编号。已提交直接使用回执；预览仍有效时可用原票据重试；未提交且预览过期时重新预览。 |

管理页面与上游都可以查询原请求。处理中显示采集状态，采集失败包含错误详情。写入使用同一事务保存资产、版本、请求与成功回执。提交前取消可丢弃预览，提交后取消返回已提交的结果。用 `listImports(envId)`（最近导入记录）找回本环境的任务。原始清单在成功、取消或清理过期预览时移除。超过详细回执保留期后仅留精简结果以识别重复提交。旧插件重启或响应丢失时，重试仅限该环境。

### 升级与旧版推送

现有来源登记、环境、主机编号和关联配置直接沿用。对旧插件继续使用原有的 Cordis 服务映射。一个旧服务只能持有一个接收器时，应只用一个来源关联多个环境。旧请求单次只含一个环境时按该环境比较修订；空清单可显式填写顶层 `envId`。混合环境清单仍兼容原入口，遇到范围修订冲突应拆开逐环境发送。可确认归属的旧修订迁入相应环境。旧数据库只保存最后一张来源回执，缺失的各环境历史无法还原。

同一环境第一次通过新版协议提交后，旧接口继续写入该环境须先预览，再以完全相同的旧清单和修订提交。其他环境可以继续独立使用旧接口。升级来源插件以使用新帮助函数时，移除该来源在旧映射中的条目并按原来源标识登记；保留页面上的环境与凭据配置。

## 旧版服务绑定与清单格式

1. 在环境管理的「插件接入」页登记来源标识，例如 `aws-lab`。选择允许写入的环境，并建立「上游凭据别名 → 本地凭据」映射。未映射的别名会使本次提交失败；暂时没有凭据时可省略别名。
   来源也可仅提交用户名。操作者随后可在该节点的「登录设置」为现有账号填入专属密码。同一来源的同一环境、节点端点、账号标识和用户名保持一致时，后续同步保留此密码。
2. 来源插件通过 DSH 的 Cordis 服务注册机制提供名称，例如 `awsEnvironmentInventory`。服务实现 `attachEnvironmentSink(sink)`，保存接收器并返回解绑函数。解绑应比较接收器身份，以免旧实例解绑时清除新接收器。
3. 在环境管理插件配置中设置 `providerServices: {"aws-lab":"awsEnvironmentInventory"}`。环境管理插件根据这项可信配置绑定来源身份。来源插件通过获得的 `sink.sync(envelope, {preview})` 提交，调用时无需填写来源标识。
4. 开发时用 `preview: true` 查看差异，再以同一内容及修订号提交。只有提交成功才更新上游的同步检查点。服务解绑或插件停止后，调用者需要等待新的接收器。

接收器仅提供资产同步能力。授权、凭据内容、主机信任和命令策略由环境管理插件维护。云账户认证与主机登录凭据独立配置。

在「管理 → 插件接入」可以给来源设置显示名称。点击「改名」后，资产列表使用新名称，部署绑定继续使用原来源标识，允许写入的环境、凭据映射和同步修订号继续有效。旧版登记的来源默认显示原标识。

点击「删除」并确认后，该来源的预览、提交和旧修订重试都会被拒绝。已导入的主机转为手动维护，主机编号、账号、已存密码和密钥指纹继续有效。其所属环境、授权和现有连接保留。以后若用相同标识重新登记，上游可从修订 1 重新同步，导入记录与此前保留的本地主机各自独立。

## 终端类型与重新导入

主机字段 `terminalType`（终端类型）可选。管理端按该字段选择登录和命令执行方式。物理机和虚拟机都可使用以下任一类型。

| 取值 | 登录目标 |
|---|---|
| `bash` | Linux 的 Bash 命令解释器 |
| `vrp` | 华为 VRP（Versatile Routing Platform，通用路由平台）设备命令行 |

对于已知的华为设备，首次导入就填写 `vrp`，或者由管理员在首次连接前手工选择。来源无法确认时省略该字段。新资产未指定类型时使用 `bash`。重新导入同一来源、同一环境、同一 `externalId`（外部标识）的资产时，省略字段会保留上次声明，显式填写才更改来源类型。空字符串、空值和未知值会导致本批来源清单校验失败。仅支持旧格式的接收端须先升级才能接收新字段。

本地选择优先于来源声明。管理员可在节点设置中恢复跟随来源，立即应用最新的来源类型。比如上游初次未声明类型，管理员将某台交换机设为 `vrp`，之后重新导入时即使上游填了 `bash`，该节点仍按 `vrp` 连接。其他环境中的同号资产不受影响。预览后如果管理员改了本地设置，请刷新目标并重新预览。

管理端通过 `host.put`（保存主机）提交 `{host:{id,terminalType:'vrp'}}` 进行本地覆盖。对于来源资产，提交 `{host:{id,terminalType:null}}` 取消覆盖，省略字段则保留原设置。主机快照中的 `terminalType` 始终为生效值，只有本地覆盖时才另含 `sourceTerminalType`（来源原值）。这个字段仅供管理端读取，来源不得提交。删除来源登记后保留节点当前生效类型，移除该节点再重新导入则按新资产处理。

## 清单样例

`JSON`（JavaScript Object Notation，结构化数据格式）示例使用保留的文档地址，`default` 是内置默认环境。凭据别名 `fleet-reader` 须先映射到本地凭据。

```json
{
  "schemaVersion": 1,
  "revision": 17,
  "mode": "full",
  "hosts": [
    {
      "externalId": "123456789012/ap-northeast-1/i-example",
      "envId": "default",
      "name": "compute-01",
      "kind": "vm",
      "address": "192.0.2.21",
      "port": 22,
      "identities": [
        {"id": "ops", "user": "ubuntu", "credentialRef": "fleet-reader"}
      ],
      "defaultIdentityId": "ops"
    },
    {
      "externalId": "network/switch-01",
      "envId": "default",
      "name": "switch-01",
      "kind": "physical",
      "terminalType": "vrp",
      "address": "192.0.2.22",
      "identities": [{"id": "ops", "user": "operator"}]
    }
  ]
}
```

| 字段 | 约定 |
|---|---|
| `schemaVersion`、`revision` | 模式版本固定为 1。旧协议的单环境清单按该来源及目标环境递增；同一请求重试使用原修订。 |
| `mode` | `full` 为完整清单，缺失资产会列入待核对的告警并保留；`partial` 为本次已确认的资产，其他资产保持原状。 |
| `externalId` | 在该来源及目标环境下稳定且唯一的外部标识。同一来源登记与目标环境内，稳定的外部标识用于匹配本地主机。修改来源或主机的显示名后可继续按原标识同步。 |
| `envId` | 必须落在已登记范围。若登记时仅授权了一个环境，可省略此字段。 |
| `kind`、`address`、`port` | `vm` 表示虚拟机，`physical` 表示物理机。地址填写域名或网络地址，端口默认为 22。 |
| `terminalType` | 可选的终端类型，支持 `bash` 和 `vrp`。省略时遵循上方重新导入规则。 |
| `identities` | 可登记多个「登录身份标识、远端用户名、凭据别名」。缺少用户名时传空数组，资产先入库，待资料齐全后再同步。 |
| `defaultIdentityId` | 必须对应本主机的一项身份。省略时取第一项。 |

同一修订、同一清单重试返回原有回执及 `replayed: true`。同一修订使用不同内容、过期修订、重复外部标识、非法字段、越界环境或未登记的凭据别名都会导致整批驳回。生成方应固定排序，并在重试时发送同一批原始内容。一个请求最多 10,000 台主机和 5 MiB（Mebibyte，二进制兆字节）。

回执包含 `source`（来源）、`revision`（修订）、`created/updated/unchanged`（新增、更新、未变化数量）、`changes`（逐项结果）及 `warnings`（待核对事项）。预览回执有 `preview: true`。更换服务器地址或端口后，下次登录需要重新核验指纹。同一服务器仅调整登录账号或凭据映射时，保留已有指纹。生产调用前始终按实际对话、节点和身份检查接入授权与命令策略。

## 手工迁移

工作区绑定由环境管理插件的所有者维护。上游同步无法添加、移除或导出绑定。向已有环境同步主机后，已绑定的工作区可以查询这些主机。

「环境资产」支持以上游之外的本地清单为单位导入及导出。原生 JSON 包含 `schemaVersion`、`environments` 与 `hosts`。使用 `credentialId` 引用本地凭据。目标工作区无对应凭据时，预览会指出待关联的账号。环境中尚无主机时，使用 JSON 可以一并迁移该空环境。

CSV（Comma-Separated Values，逗号分隔值）一行对应一个登录身份；同一主机可重复出现，通过 `id` 合并。表头至少包含 `name,address`。未提供主机标识时，根据环境、地址和端口稳定生成标识。共享凭据引用可随表格迁移。本机专属密码及其私有引用不会进入导出文件，迁移到新工作区后可在各节点账号内重新填写密码，并于首次登录时核验指纹。

两种导出格式均只携带生效的终端类型。导入缺少此字段的旧文件时，新主机使用 `bash`，已有主机保留原类型。表格中同一主机的多行应填写一致的终端类型，留空视为省略。手工迁移不能覆盖已由来源插件管理的主机。

```csv
id,name,envId,envName,kind,address,port,identityId,user,credentialId,defaultIdentityId,terminalType
local-01,compute-01,default,默认环境,physical,192.0.2.31,22,ops,ops,,ops,bash
local-01,compute-01,default,默认环境,physical,192.0.2.31,22,read,observer,,ops,bash
local-02,switch-01,default,默认环境,physical,192.0.2.32,22,ops,operator,,ops,vrp
```

## 对话目录与操作范围

每个对话按节点和登录身份维护自己的共享终端。从「授权中心 → 会话连接」打开共享终端时默认只读。操作者点「接管输入」后可在原终端操作，完成后点「交还 AI」（Artificial Intelligence，人工智能）。在 Bash 终端中双方共用远端当前目录和前台程序。在 VRP 终端中双方共用设备当前视图。命令按当前节点适用的全局、环境和主机规则判断，详情见[人和对话共用终端](guide.zh-CN.md#人和对话共用终端)。
