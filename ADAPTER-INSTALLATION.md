# Clash Verge Adapter 安装说明

> Adapter App 版本：`1.0.0-rc.1-qa` ｜ MCP npm 包版本：`1.0.0-rc.1` ｜ 上游 Clash Verge Rev：`2.5.1` ｜ Adapter Protocol：`v1`

## 1. 当前安装模型

Adapter 是集成到 Clash Verge Rev App 内的本地控制适配层。完整安装会把经过校验的 Adapter `.app` 安装到 `/Applications/Clash Verge.app`，同时保留一份可校验、可恢复的官方 App 备份。MCP Server 仍以 `clash-control` 这个唯一 server key 接入 Codex、ZCode 或 TRAE。

安装脚本有两种明确模式：

- **完整安装**：必须提供 `--adapter-build <path-to-app>`；执行 staging 校验、官方 App 备份、事务替换、凭据写入和客户端配置。
- **仅配置 MCP**：必须显式使用 `--configure-only`；只更新凭据和所选客户端配置，不能视为 Adapter 已安装。

> `--adapter-build` 与 `--configure-only` 至少要选择一个。没有 Adapter Build 时，脚本不会再把“仅写配置”报告成完整安装。

## 2. 安全边界

1. 正式安装默认要求 `.app` 通过严格 codesign 校验和 Gatekeeper 验收。
2. `--allow-unsigned-qa` 只用于本机 QA 的未公证、未正式签名构建，不得用于对外发行或生产安装。
3. `--dry-run` 是零写盘预演；它不会创建目录、写凭据、修改客户端配置或替换 App。
4. 完整安装或升级前必须退出 Clash Verge；脚本不会在 App 运行时执行真实替换。
5. 安装、升级和卸载使用同一进程级操作锁，避免并发修改。
6. 安装脚本不切换 Profile、不修改订阅，也不主动改变网络状态。
7. Adapter Build 禁用上游 Clash Verge 自动更新；Adapter 升级只能通过本项目的可验证升级事务执行。
8. 上游脚本可能在签名 bundle 内生成唯一的 `.original_dns.txt` 运行时文件。安装器只在路径、owner、权限、link count、大小与 IP/`empty` 内容全部安全时忽略它进行规范化 hash；任何其他新增资源仍会拒绝。

## 3. 前置条件

| 项 | 要求 |
|---|---|
| 操作系统 | macOS |
| Node.js | 20.19.0 或更高 LTS |
| 官方 App | `/Applications/Clash Verge.app`，Bundle ID 为 `io.github.clash-verge-rev.clash-verge-rev`，版本必须是已测试的 `2.5.1` |
| 安装唯一性 | 不得同时存在其他候选 `Clash Verge.app`，否则脚本因歧义而停止 |
| Adapter Build | 一个真实 `.app` 目录，含正确 Bundle ID、版本、架构、三个必需可执行文件和 `adapter-manifest.json` |
| Controller | 已配置 Clash Verge external controller URL 与 secret，或已设置 `CLASH_CONTROLLER_URL` / `CLASH_CONTROLLER_SECRET` |
| MCP 构建 | 仓库已执行 `npm run build`，`dist/index.js` 存在 |

Adapter Build 必须包含：

- `Contents/MacOS/clash-verge`
- `Contents/MacOS/verge-mihomo`
- `Contents/MacOS/verge-mihomo-alpha`
- `Contents/Resources/adapter-manifest.json`，或 Tauri 打包后的 `Contents/Resources/resources/adapter-manifest.json`

## 4. 完整安装

以下命令使用统一入口 `clash-control-adapter`。源码仓内先执行 `npm ci`，
然后使用 `npm exec -- clash-control-adapter ...`；未来若从 npm 全局安装，
可直接执行 `clash-control-adapter ...`。四个独立 `.mjs` 文件仅保留为
开发调试入口。

### 4.1 先构建 MCP

```bash
npm ci
npm run build
```

### 4.2 先做零写盘预演

以下示例只为 Codex 和 ZCode 安装：

```bash
npm exec -- clash-control-adapter install \
  --dry-run \
  --adapter-build "/absolute/path/to/Clash Verge.app" \
  --clients codex,zcode
```

如果当前 Build 只是本机 QA 的未公证构建，在预演和真实安装中都要显式添加：

```bash
--allow-unsigned-qa
```

### 4.3 退出 Clash Verge 后执行真实安装

生产签名构建：

```bash
npm exec -- clash-control-adapter install \
  --adapter-build "/absolute/path/to/Clash Verge.app" \
  --clients codex,zcode
```

本机 QA 构建：

```bash
npm exec -- clash-control-adapter install \
  --adapter-build "/absolute/path/to/Clash Verge.app" \
  --clients codex,zcode \
  --allow-unsigned-qa
```

默认会对 MCP 子进程执行 `initialize` 和 `tools/list`。`--no-spawn-mcp` 只能用于有明确原因的诊断，不属于完整安装验收。

### 4.4 安装事务实际执行的步骤

1. 只读探测官方 App 的路径、Bundle ID、版本、架构、严格签名、Gatekeeper 接受状态、运行状态和多安装歧义；临时自签名 App 不能作为官方恢复基线。
2. 校验源 Adapter Build，并复制到私有 staging 目录后重新校验内容哈希。
3. 在第一次目标写入前，持久化私有 acceptance journal，并备份官方 App、凭据与原活动 Profile UID。
4. 原子写入 Adapter 凭据；每个客户端配置在替换前先把 rollback intent 和 before/after hash 写进 journal。
5. 仅更新 `--clients` 指定客户端的 `clash-control` 配置，保留其他 MCP Server。
6. 启动 MCP 子进程完成安装前 `initialize` / `tools/list` 基础握手。
7. 通过同文件系统 rename 事务替换 `/Applications/Clash Verge.app`，全过程记录 App transaction journal。
8. 写入安装 manifest，把官方恢复 lineage 与 acceptance journal、实际客户端集合绑定。
9. 全部文件落盘后才进入 `PENDING_RESTART`。进程内失败和重启后验收失败使用同一 durable recovery，恢复 App、凭据和客户端配置，并核对原 Profile 与只读网络探针；无法证明恢复时返回 `RECOVERY_REQUIRED`。

安装结束状态是 `PENDING_RESTART`。需要重新启动 Clash Verge 和所选 MCP 客户端，再执行完整验证。

## 5. 仅配置 MCP

如果 Adapter App 已由其他受控流程安装，只刷新 MCP 配置时使用：

```bash
npm exec -- clash-control-adapter install \
  --configure-only \
  --clients trae
```

此模式不会替换 App，也不能用于证明 Adapter Build 已安装。它仍会生成或更新凭据，并对所选客户端执行 MCP 握手。

## 6. 选择客户端

安装和升级应显式使用实际客户端集合：

```bash
--clients codex
--clients codex,zcode
--clients codex,zcode,trae
```

不传 `--clients` 时，首次安装默认目标为 `codex,zcode,trae`；对已安装 Adapter
执行升级或配置刷新时，会沿用已验证 journal 中记录的客户端集合和精确配置路径。
若再次显式传入，集合必须与记录完全一致（顺序可不同）。当前不支持通过升级命令增删
客户端；这样可以避免旧配置和 Controller Secret 脱离后续卸载记录。

| 客户端 | 当前全局配置路径 |
|---|---|
| Codex | `~/.codex/config.toml` |
| ZCode | `~/.zcode/cli/config.json` |
| TRAE | 从已存在的全局候选路径中唯一探测；不会写项目内 `.trae/mcp.json` |

TRAE 的候选包括各产品变体的 `~/Library/Application Support/.../User/mcp.json` 和 `~/.trae/mcp.json`。若存在多个候选，脚本会停止；可用 `TRAE_MCP_CONFIG` 显式指定真实全局文件。

## 7. 安装产物与备份

| 路径 | 用途 |
|---|---|
| `/Applications/Clash Verge.app` | 安装后的 Adapter App |
| `~/Library/Application Support/clash-control-mcp/adapter/credentials.json` | Adapter 凭据，要求 owner 为当前用户、权限 `0600` |
| `~/Library/Application Support/clash-control-mcp/adapter/staging/` | 私有 App staging |
| `~/Library/Application Support/clash-control-mcp/adapter/backups/` | 安装 manifest、官方 App 备份、事务 journal 与客户端配置恢复记录 |
| `~/Library/Application Support/clash-control-mcp/adapter/leases/` | Adapter operation leases |

最后一份可恢复的官方 App 备份不会在卸载成功前删除。

## 8. 升级

完整升级同样必须提供新 `.app`：

```bash
npm exec -- clash-control-adapter upgrade \
  --dry-run \
  --adapter-build "/absolute/path/to/new/Clash Verge.app" \
  --clients codex,zcode

npm exec -- clash-control-adapter upgrade \
  --adapter-build "/absolute/path/to/new/Clash Verge.app" \
  --clients codex,zcode
```

本机 QA Build 需在两条命令中加入 `--allow-unsigned-qa`。默认保留 token 与 `installationId`；只有显式传入 `--rotate-token` 才轮换 token：

```bash
npm exec -- clash-control-adapter upgrade \
  --adapter-build "/absolute/path/to/new/Clash Verge.app" \
  --clients codex,zcode \
  --rotate-token
```

仅刷新 MCP 配置：

```bash
npm exec -- clash-control-adapter upgrade \
  --configure-only \
  --clients codex,zcode
```

升级同样使用 staging、哈希校验、备份、App rename 事务和失败回滚。完成后状态为 `PENDING_RESTART`。
升级只接受已提交为 `VERIFIED` 的安装/升级 lineage。早期没有 acceptance journal 的
Adapter 安装不会被自动迁移；应先依据可信备份恢复官方 App，再使用当前安装流程重新
安装。脚本不会用未验证的旧 manifest 猜测客户端或恢复范围。

## 9. 完整验证

没有 active acceptance journal 时，验证器可作为只读诊断器。完整安装/升级留下 `PENDING_RESTART` 时，验证器是原安装事务的第二阶段：成功会提交 `VERIFIED` lineage，失败只有在显式授权 `--recover-on-failure` 时才自动恢复。

结构验证：

```bash
npm exec -- clash-control-adapter verify \
  --clients codex,zcode
```

安装验收推荐命令：

```bash
npm exec -- clash-control-adapter verify \
  --clients codex,zcode \
  --recover-on-failure
```

本机 QA Build 还需添加 `--allow-unsigned-qa`。完整验证包括：

1. `/Applications/Clash Verge.app` 的 Bundle、版本、架构、必需 sidecar、manifest、签名/公证策略和 bundle hash。
2. 凭据文件的文件类型、单硬链接、owner、`0600` 权限及严格 schema。
3. 所选客户端的 `clash-control` 配置、Controller 环境字段和 `CLASH_VERGE_ADAPTER_TOKEN_FILE`。
4. 对 active acceptance 强制按安全顺序执行：错误 token 必须 `401` → 用 `lsof`/`ps` 核对监听进程属于当前用户且可执行文件来自已检查的 `/Applications/Clash Verge.app` → 正确 token 的 health 与版本/capability 核对 → 真实读取 Profile 且 UID 未变 → 再次核对监听进程未变化。
5. 随后真实启动 MCP 子进程，完成 `initialize` / `tools/list`，并调用、解析和核对 `clash.capabilities` 的 Adapter 握手字段。
6. 全部通过才把 journal 和升级 lineage 提交为 `VERIFIED`。任一关键项失败时，`--recover-on-failure` 会正常退出 App、恢复操作前 App/凭据/客户端配置、重启原 App，并验证 Profile UID、Controller 及不改变节点的出网 delay probe。

完整验收不会刷新订阅、切换 Profile、切换节点或修改网络设置。若省略 `--recover-on-failure`，失败只报告并保留 `PENDING_RESTART`；该模式不属于生产验收闭环。

## 10. 卸载并恢复官方 App

先预演：

```bash
npm exec -- clash-control-adapter uninstall --dry-run
```

退出 Clash Verge 后执行：

```bash
npm exec -- clash-control-adapter uninstall
```

卸载脚本会：

1. 查找最新的安装 manifest 和仍存在的官方 App 备份；找不到时 fail closed，不做破坏性卸载。
2. 在第一次目标变更前写入 durable uninstall acceptance journal；中断后先恢复原 Adapter App 和客户端配置，再允许重试。
3. 校验并恢复官方 App，恢复失败时保留或自动恢复当前 Adapter App。
4. 只从已验证 install manifest 记录的客户端移除由本安装器生成且身份完全匹配的 `clash-control` 受管理配置；若用户已接管或修改该 key，则 fail closed。
5. 启动恢复后的官方 App，核对官方 bundle 身份、规范化 hash、原活动 Profile UID、Controller 健康与只读网络探针；全部通过后才把 journal/lineage 标为 `VERIFIED`。
6. App 与客户端配置全部提交后才删除凭据与 leases；备份 manifest 和最后一份可恢复官方 App 备份继续保留。

需要保留凭据和 leases 时使用：

```bash
npm exec -- clash-control-adapter uninstall \
  --clients codex,zcode \
  --keep-credentials
```

## 11. 凭据与客户端配置

凭据固定为以下字段，未知字段会被拒绝：

| 字段 | 要求 |
|---|---|
| `protocolVersion` | 必须是 `v1` |
| `endpoint` | 必须精确为 `http://127.0.0.1:33331` |
| `token` | 至少 32 字符；当前生成 64 位 hex |
| `createdAt` | 有效 Unix 毫秒时间戳 |
| `installationId` | UUID |

客户端配置不写入 token 本文，只写入：

- `CLASH_VERGE_ADAPTER_TOKEN_FILE`：指向上面的 `credentials.json`
- `CLASH_CONTROLLER_URL`
- `CLASH_CONTROLLER_SECRET`
- 可选 `CLASH_CONTROLLER_SOCKET`

安装器更新的是同一个 `clash-control` server key，不会额外创建第二个 Adapter server。

## 12. 故障与恢复

| 现象 | 含义与处理 |
|---|---|
| `--adapter-build is required` | 完整安装/升级未提供 `.app`；补充参数，或明确改用 `--configure-only` |
| `Clash Verge is running` | 退出 Clash Verge 后重试；不要强制覆盖运行中的 App |
| `multiple installations detected` | 存在多个候选 App，先消除歧义 |
| Adapter Build 签名/公证失败 | 正式构建应修复签名；只有本机 QA 才能显式用 `--allow-unsigned-qa` |
| Controller configuration not found | 设置 Clash Verge external controller URL/secret，或提供对应环境变量 |
| `RECOVERY_REQUIRED` | 自动恢复未完成；停止后续安装并检查 `backups/` 下 manifest 与 transaction journal |
| TRAE config path ambiguous | 设置 `TRAE_MCP_CONFIG` 为唯一真实全局路径 |
| 验证某个客户端失败 | 确认 `--clients` 与实际安装集合一致，并重启对应客户端 |

安装或升级启动时会扫描未完成的 App transaction journal，并尝试恢复被中断的替换操作。不要手工删除 `backups/` 或 transaction journal，除非已完成独立恢复和哈希核对。

## 13. PoC 限制

1. `1.0.0-rc.1-qa` 不是已签名的生产发行版；未签名或未公证构建只允许本机 QA。
2. 安装器完成后不会自动启动 Clash Verge；必须重启 App 和 MCP 客户端后再验证。
3. 安装验证覆盖 App、凭据、客户端配置、监听进程身份、HTTP 鉴权和 MCP 握手；真实 Profile 刷新、激活、commit、rollback 与重启恢复需另行做受控桌面验收。
4. 不得以 `--configure-only` 的成功代替 Adapter App 安装成功。
5. GPL-3.0 相关发行义务与免责声明适用于 Adapter App；MCP Server 自身许可证以仓库声明为准。
