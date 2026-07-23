# Clash Verge Adapter 发行检查清单

> Adapter App 版本：`1.0.0-rc.1-qa` ｜ MCP npm 包版本：`1.0.0-rc.1` ｜ 上游 Clash Verge Rev：`2.5.1` ｜ Adapter Protocol：`v1`

本清单对应当前“完整 `.app` 事务安装”模型。`--configure-only` 只验证 MCP 配置路径，不能替代完整安装、升级或卸载验收。

## 1. 发行物检查

### 1.1 App Bundle

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 1.1.1 | Bundle 类型 | 发行物是真实 `.app` 目录，不是 symlink、单二进制或伪目录 | ☐ |
| 1.1.2 | Bundle ID | `io.github.clash-verge-rev.clash-verge-rev` | ☐ |
| 1.1.3 | 上游版本 | `CFBundleShortVersionString` 为支持矩阵中的 `2.5.1` | ☐ |
| 1.1.4 | 主程序 | `Contents/MacOS/clash-verge` 存在且架构与当前机器兼容 | ☐ |
| 1.1.5 | Sidecar | `verge-mihomo`、`verge-mihomo-alpha` 均存在且可执行 | ☐ |
| 1.1.6 | Adapter manifest | Resources 内存在 `adapter-manifest.json`，`adapterProtocolVersion=v1`，上游版本匹配 | ☐ |
| 1.1.7 | Bundle hash | 源 Build 与 staging 副本的目录内容哈希一致 | ☐ |

### 1.2 签名、公证与 QA 例外

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 1.2.1 | 生产 codesign | `codesign --verify --deep --strict` 通过 | ☐ |
| 1.2.2 | 生产 Gatekeeper | `spctl --assess --type execute` 通过 | ☐ |
| 1.2.3 | QA 例外 | 未签名/未公证 Build 仅在本机 QA 中显式传 `--allow-unsigned-qa` | ☐ |
| 1.2.4 | 无隐式放行 | 正式安装、升级和验证命令均未携带 QA 例外参数 | ☐ |
| 1.2.5 | 供应链 | 发布渠道同时提供 bundle hash/checksum 与对应源码/tag | ☐ |
| 1.2.6 | 上游运行时文件 | 仅允许严格校验后的 `.original_dns.txt` 参与规范化签名/hash；其他新增资源全部拒绝 | ☐ |

### 1.3 Manifest 与协议

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 1.3.1 | Adapter 版本 | `adapterVersion=1.0.0-rc.1-qa` | ☐ |
| 1.3.2 | 上游版本 | `upstreamVergeTag=v2.5.1`，commit 与发布源码一致 | ☐ |
| 1.3.3 | 协议版本 | `adapterProtocolVersion=v1` | ☐ |
| 1.3.4 | 架构声明 | `architectures` 与实际发行 bundle 一致 | ☐ |
| 1.3.5 | Capabilities | Profile 与 operation capabilities 和实际 HTTP/MCP 路由一致 | ☐ |
| 1.3.6 | 更新策略 | `upstreamUpdaterPolicy=disabled`，Tauri 更新端点/权限/产物均关闭，启动时清理上游遗留更新缓存 | ☐ |

### 1.4 许可证

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 1.4.1 | Adapter App | GPL-3.0 声明、完整许可证和对应源码可获取 | ☐ |
| 1.4.2 | 上游修改 | 对 Clash Verge Rev 的修改清单、来源 tag/commit 与构建步骤可追溯 | ☐ |
| 1.4.3 | MCP Server | MCP Server 包的许可证声明与 `package.json`、发行包内容一致 | ☐ |

### 1.5 npm 包与命令入口

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 1.5.1 | 新鲜构建 | `npm pack` 通过 `prepack` 重新构建 `dist/`，不能打包陈旧产物 | ☐ |
| 1.5.2 | 生命周期 CLI | `clash-control-adapter install/upgrade/verify/uninstall --help` 均可从打包产物运行 | ☐ |
| 1.5.3 | 包内容 | README、安装说明、`adapter-manifest.json`、ROADMAP、schema 与所有 CLI 依赖脚本均在 tarball 中；本维护者检查表不进入 npm 包 | ☐ |
| 1.5.4 | 隐私审计 | tarball 不含真实开发者本机路径、token、Controller secret、临时 journal、备份或 symlink；`/Users/you/...` 等明确占位示例允许保留 | ☐ |
| 1.5.5 | 运行时 | `package.json` 明确要求 Node.js 20.19.0 或更新版本 | ☐ |

## 2. 安装器静态与隔离验收

所有自动化验收使用临时 fake `.app` 和临时 HOME，不得触碰真实 `/Applications/Clash Verge.app`、真实 Profile 或真实网络。

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 2.1 | dry-run 零写盘 | 安装、升级、卸载的 `--dry-run` 不创建目录、不写凭据、不改配置、不替换 App | ☐ |
| 2.2 | 参数门 | 完整 install/upgrade 未传 `--adapter-build` 时失败；只有显式 `--configure-only` 可跳过 Build | ☐ |
| 2.3 | Build 拒绝路径 | Bundle ID、版本、架构、sidecar、manifest、签名或公证不合格时 fail closed | ☐ |
| 2.4 | QA 门 | 未签名 Build 未传 `--allow-unsigned-qa` 时失败，显式 QA 模式仅用于隔离测试 | ☐ |
| 2.5 | staging 完整性 | staging 后重新校验，源与副本 bundle hash 完全一致 | ☐ |
| 2.6 | 操作锁 | 并发 install/upgrade/uninstall 只有一个可进入写阶段，stale lock 可安全恢复 | ☐ |
| 2.7 | 中断恢复 | rename 两阶段各故障点均能恢复原 App；journal 可驱动下次启动恢复 | ☐ |
| 2.8 | 配置回滚 | 安装或升级失败后，旧客户端配置、旧凭据和旧 App 均恢复；新建配置不残留 | ☐ |
| 2.9 | 卸载回滚 | durable outer journal 在首次目标写入前存在；任何中断均恢复当前 Adapter App、客户端配置与 lineage，凭据只在提交后清理 | ☐ |
| 2.10 | 更新防回归 | Adapter 源码仓的 `adapter:check-updater-disabled` 通过 | ☐ |
| 2.11 | Acceptance journal | 第一次目标写入前持久化；owner/mode/nlink/schema/path/CAS 均 fail closed，日志不含 token/secret | ☐ |
| 2.12 | 崩溃续作 | `PREPARED/PENDING_RESTART/RECOVERING/RECOVERY_REQUIRED` 均可按 before/after CAS 安全恢复；SIGKILL 后不永久卡死 | ☐ |
| 2.13 | 漂移保护 | App、凭据或任一客户端配置发生第三方漂移时，恢复在任何目标写入前停止 | ☐ |
| 2.14 | 路径边界 | journal、backup 及目标父目录逐级拒绝 symlink；恢复不得删除或覆盖备份根以外的文件 | ☐ |

## 3. 凭据安全

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 3.1 | 凭据路径 | `~/Library/Application Support/clash-control-mcp/adapter/credentials.json` | ☐ |
| 3.2 | 目录/文件权限 | Adapter 目录 `0700`，凭据文件 `0600`，owner 为当前用户 | ☐ |
| 3.3 | 文件安全 | regular file、`nlink=1`、禁止 symlink 跟随、大小受限 | ☐ |
| 3.4 | 严格 schema | 只接受 `protocolVersion/endpoint/token/createdAt/installationId`，未知字段被拒绝 | ☐ |
| 3.5 | 固定 endpoint | endpoint 精确为 `http://127.0.0.1:33331` | ☐ |
| 3.6 | Token 不泄露 | token 不出现在命令行、stdout/stderr、日志或客户端配置正文 | ☐ |
| 3.7 | Token file | 客户端只配置 `CLASH_VERGE_ADAPTER_TOKEN_FILE` 指向 `credentials.json` | ☐ |
| 3.8 | 轮换语义 | upgrade 默认保留 token 和 `installationId`；`--rotate-token` 只轮换 token | ☐ |
| 3.9 | 旧 token | 轮换后旧 token 返回 `401`，新 token 可通过 health/MCP 验证 | ☐ |

## 4. 客户端配置验收

### 4.1 选择范围

安装、升级、验证和卸载使用同一个显式客户端集合，例如：

```bash
--clients codex,zcode
```

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 4.1.1 | 显式集合 | 验收记录写明实际安装客户端；未安装客户端不纳入验证 | ☐ |
| 4.1.2 | Codex | 仅更新 `~/.codex/config.toml` 中受管理的 `clash-control` block | ☐ |
| 4.1.3 | ZCode | 仅更新 `~/.zcode/cli/config.json` 的 `mcp.servers.clash-control` | ☐ |
| 4.1.4 | TRAE | 只写唯一探测到的全局 `mcp.json`，不写项目内 `.trae/mcp.json` | ☐ |
| 4.1.5 | TRAE 歧义 | 多个候选配置时 fail closed；`TRAE_MCP_CONFIG` 可显式消歧 | ☐ |
| 4.1.6 | 其他 Server | 安装、升级、卸载前后，其他 MCP Server 内容保持不变 | ☐ |
| 4.1.7 | 单一 key | 只存在 `clash-control`，不额外创建 Adapter 专用 server key | ☐ |

### 4.2 Controller 字段

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 4.2.1 | URL/secret | 所选客户端包含 `CLASH_CONTROLLER_URL` 与 `CLASH_CONTROLLER_SECRET` | ☐ |
| 4.2.2 | 可选 socket | 有本地 socket 时正确保留 `CLASH_CONTROLLER_SOCKET` | ☐ |
| 4.2.3 | 缺失处理 | 无法解析 Controller 时安装/升级停止，不写入必然启动失败的配置 | ☐ |

## 5. 受控真实安装验收

### 5.1 安装前

- [ ] 已备份当前 Profile/配置的必要证据，但不主动改网络。
- [ ] `/Applications/Clash Verge.app` 是唯一受支持的官方 `2.5.1` App。
- [ ] Clash Verge 已完全退出。
- [ ] MCP 已执行 `npm run build`。
- [ ] 已记录 Adapter Build 绝对路径、hash、签名/公证状态和实际客户端集合。

先执行零写盘预演：

```bash
npm exec -- clash-control-adapter install \
  --dry-run \
  --adapter-build "/absolute/path/to/Clash Verge.app" \
  --clients codex,zcode
```

生产签名 Build 的真实安装：

```bash
npm exec -- clash-control-adapter install \
  --adapter-build "/absolute/path/to/Clash Verge.app" \
  --clients codex,zcode
```

本机未公证 QA Build 才可追加 `--allow-unsigned-qa`。

### 5.2 App 事务

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 5.2.1 | 官方备份 | 备份 App 存在，bundle hash 与安装前官方 App 一致 | ☐ |
| 5.2.2 | Journal | install transaction journal 已记录备份、目标、staging 和最终状态 | ☐ |
| 5.2.3 | Manifest | install manifest 指向有效官方备份并记录 Adapter Build 元数据 | ☐ |
| 5.2.4 | 新 App | `/Applications/Clash Verge.app` 的 hash 与已验证 staging Build 一致 | ☐ |
| 5.2.5 | 状态语义 | 安装器报告 `PENDING_RESTART`，没有把“文件已替换”冒充“运行时已验收” | ☐ |

### 5.3 重启后的完整验证

重启 Clash Verge 和实际所选 MCP 客户端后执行：

```bash
npm exec -- clash-control-adapter verify \
  --clients codex,zcode \
  --recover-on-failure
```

本机 QA Build 验证时追加 `--allow-unsigned-qa`。

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 5.3.1 | App 校验 | 当前 App 的结构、manifest、hash 和签名策略全部通过 | ☐ |
| 5.3.2 | 凭据校验 | 文件安全属性与严格 schema 全部通过 | ☐ |
| 5.3.3 | 客户端集合 | 只验证 `--clients` 指定集合，且每个均通过 | ☐ |
| 5.3.4 | health / Profile | 正确 token 返回成功，协议/Verge 版本和 capabilities 一致，且 Profile 只读请求成功 | ☐ |
| 5.3.5 | auth fail | 错误 token 返回 `401`，响应不泄露敏感信息 | ☐ |
| 5.3.6 | MCP 握手 | 子进程 `initialize` / `tools/list` 成功，工具列表非空，并真实调用 `clash.capabilities` 成功 | ☐ |
| 5.3.7 | 固定顺序 | health → 错误认证 `401` → Profile 只读/UID → MCP initialize/tools-list → `clash.capabilities` | ☐ |
| 5.3.8 | 跨重启终态 | 成功后 acceptance journal 与 lineage 均为 `VERIFIED` | ☐ |
| 5.3.9 | 自动恢复 | 任一关键项失败时恢复原 App、凭据和客户端配置，并验证原 Profile、Controller 与只读出网 delay probe | ☐ |

## 6. 升级验收

升级也必须提供新 Build，除非明确只刷新配置：

```bash
npm exec -- clash-control-adapter upgrade \
  --adapter-build "/absolute/path/to/new/Clash Verge.app" \
  --clients codex,zcode
```

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 6.1 | 参数门 | 未传 Build 且未用 `--configure-only` 时失败 | ☐ |
| 6.2 | App 备份 | 当前 Adapter App 在替换前有可验证备份 | ☐ |
| 6.3 | 凭据延续 | 默认 token、`installationId` 不变 | ☐ |
| 6.4 | 显式轮换 | `--rotate-token` 后 installationId 不变、旧 token 失效 | ☐ |
| 6.5 | 配置范围 | 仅更新同一 `--clients` 集合和同一 `clash-control` key | ☐ |
| 6.6 | 故障回滚 | App、凭据和客户端配置任一步失败都恢复旧版本 | ☐ |
| 6.7 | 重启验证 | 重启后再次通过完整 verify 命令 | ☐ |
| 6.8 | Lineage 两阶段提交 | 验收前 current hash 仍为旧版；验收后幂等提交新版；失败恢复旧版并清理 pending 字段 | ☐ |

## 7. 卸载与官方 App 恢复

先预演，再在 Clash Verge 已退出时执行：

```bash
npm exec -- clash-control-adapter uninstall --dry-run
npm exec -- clash-control-adapter uninstall
```

| # | 检查项 | 通过条件 | 状态 |
|---|---|---|---|
| 7.1 | 恢复材料 | 存在 install manifest 与可验证的官方 App 备份；否则 fail closed | ☐ |
| 7.2 | 恢复顺序 | 先恢复官方 App，再移除客户端配置和凭据 | ☐ |
| 7.3 | 恢复 hash | 恢复后官方 App hash 与备份一致 | ☐ |
| 7.4 | 恢复失败 | 恢复失败时当前 Adapter App 未丢失 | ☐ |
| 7.5 | 配置清理 | 仅从 VERIFIED manifest 记录的客户端移除受管理 `clash-control`；显式集合必须精确匹配 | ☐ |
| 7.6 | 凭据/leases | 默认删除；`--keep-credentials` 时明确保留 | ☐ |
| 7.7 | 备份保留 | manifest 和最后一份官方 App 备份仍存在 | ☐ |
| 7.8 | 官方 App 启动 | 恢复后的官方 App 可正常启动，且不依赖 Adapter 凭据 | ☐ |
| 7.9 | 用户接管保护 | Codex/ZCode/TRAE 的 `clash-control` 与安装器记录不完全一致时拒绝删除 | ☐ |
| 7.10 | 卸载终态 | journal 与 lineage 均为 `VERIFIED` 后才清理凭据；提交后清理失败可安全重试 | ☐ |

## 8. Adapter 真实功能验收

以下步骤不由安装器模拟。必须在用户授权的真实 Clash Verge 环境中单独执行，并避免选择会导致当前网络断开的测试目标。

| # | 场景 | 通过条件 | 状态 |
|---|---|---|---|
| 8.1 | Profiles 只读 | MCP 返回的 Profile 列表与 App UI 一致 | ☐ |
| 8.2 | 刷新 | 指定 Profile 刷新成功；失败路径不影响当前激活 Profile | ☐ |
| 8.3 | 激活 | 指定测试 Profile 激活后，App UI、Adapter 读取和运行时状态一致 | ☐ |
| 8.4 | Commit | commit 后状态持久化，重启 App 后仍一致 | ☐ |
| 8.5 | Rollback | rollback 恢复前一个 Profile，operation 终态正确 | ☐ |
| 8.6 | TTL 回退 | 未 commit operation 超时后自动回退 | ☐ |
| 8.7 | 并发互斥 | pending operation 存在时第二个写操作被拒绝 | ☐ |
| 8.8 | 重启恢复 | Adapter/App 在 pending operation 中断后按 journal/lease 恢复，失败时保持写入封锁 | ☐ |

## 9. 验收证据

每次受控验收至少保存：

- 使用的 Build 绝对路径、bundle hash、签名/公证结果；
- install/upgrade/uninstall 与 verify 的完整命令和退出码；
- 明确的 `--clients` 集合；
- 安装 manifest 和 transaction journal 的脱敏副本；
- health/auth/MCP 握手结果；
- 真实功能验收前后 Profile UID、operation ID 和终态，不记录 token 或 Controller secret；
- 若失败，自动回滚结果及是否出现 `RECOVERY_REQUIRED`。

只有“完整安装 + 重启 + 完整 verify + 受控真实功能验收 + 官方 App 可恢复性”全部通过，才可把该 Build 标记为可发布候选。
