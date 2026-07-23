# Clash Verge 2.5.1 Adapter 无签名补丁安装说明

这是首个无需 Apple Developer 付费账号的发行路径。它不是新的 Clash
客户端，也不是完整 Clash Verge 安装包：补丁包只携带已经编译好的 Adapter
主程序、Adapter manifest 和本机签名所需的 entitlements。安装器以用户现有的
官方 Clash Verge `2.5.1` 为基线，在私有 staging 中重组 App，再交给现有事务
安装器完成备份、替换和回滚。

Adapter 的完整 GPL-3.0 源码位于
[huaqing0/clash-verge-adapter](https://github.com/huaqing0/clash-verge-adapter)；
MCP、安装器与补丁生成器源码位于
[huaqing0/clash-control-mcp](https://github.com/huaqing0/clash-control-mcp)。

## 支持范围

当前补丁固定支持：

- macOS Apple Silicon（`arm64`）；
- 官方 Clash Verge Rev `2.5.1`；
- 固定 Bundle ID `io.github.clash-verge-rev.clash-verge-rev`；
- `/Applications/Clash Verge.app`；
- Adapter Protocol `v1`。

版本、架构、Bundle ID、规范化全内容 hash 或主程序 hash 任一不匹配，安装器都会
停止。它不会尝试“凑合安装”到其他 Clash Verge 版本。

目标 App 仍必须先通过官方签名和 Gatekeeper 验证。全内容 hash 覆盖所有普通
文件内容、路径和符号链接目标，只忽略代码签名元数据、无安全意义的打包权限
规范化，以及 Clash Verge 自己生成且经过单独严格校验的 `.original_dns.txt`。

## 无签名意味着什么

重组后的 App 使用当前 Mac 的 Ad-hoc 签名，可以通过严格 `codesign` 完整性
检查，但没有 Apple Developer ID，也没有 Apple 公证。因此：

- 本方案不需要向 Apple 付费；
- Gatekeeper 不会把它显示为“已认证开发者”版本；
- 首次启动可能需要在 Finder 中右键选择“打开”，或到“系统设置 → 隐私与
  安全性”选择“仍要打开”；
- 只能从项目官方发布页获取，并应对照发布页单独公布的 zip SHA-256。补丁包
  内的 `SHA256SUMS.txt` 可检查传输损坏，但无法替代发布来源认证。

## 用户安装

Adapter 是当前受支持发行体验的必需组件，不是可选功能层。npm 只安装 MCP 与
生命周期命令，不会在安装钩子中静默替换 Clash Verge；用户必须显式运行下面的
预检和安装事务。

### 1. 安装 Clash Control MCP

发布到 npm 后可全局安装：

```bash
npm install --global clash-control-mcp@next
```

从源码测试时，在 MCP 仓库内执行：

```bash
npm ci
npm run build
npm link
```

### 2. 先做零写盘预检

保持 Clash Verge 运行也可以执行预检；它不会创建 staging、修改配置或替换
App：

```bash
clash-control-adapter patch-install \
  --patch-package "/absolute/path/to/Clash-Verge-2.5.1-Adapter-Unsigned-macos-arm64" \
  --dry-run
```

### 3. 退出 Clash Verge，再安装

真实安装前必须完全退出 Clash Verge。随后双击补丁目录中的
`Install Adapter.command`，或执行：

```bash
clash-control-adapter patch-install \
  --patch-package "/absolute/path/to/Clash-Verge-2.5.1-Adapter-Unsigned-macos-arm64" \
  --clients codex,zcode,trae
```

安装成功只代表文件事务进入 `PENDING_RESTART`。重新启动 Clash Verge 和实际
选择的 MCP 客户端后，双击 `Verify Adapter.command`，或执行：

```bash
clash-control-adapter patch-verify
```

只有完整验证通过，才算本机安装完成。

## 卸载

退出 Clash Verge 后双击 `Uninstall Adapter.command`，或执行：

```bash
clash-control-adapter patch-uninstall
```

卸载器只恢复安装事务留下的、hash 校验通过的官方 App 备份。找不到可信备份
时会停止，不会下载或伪造一个“原版”。客户端配置、凭据和恢复 lineage 继续
遵循 [ADAPTER-INSTALLATION.md](ADAPTER-INSTALLATION.md) 的事务规则。

## 补丁包内容

```text
Clash-Verge-2.5.1-Adapter-Unsigned-macos-arm64/
├── Install Adapter.command
├── Verify Adapter.command
├── Uninstall Adapter.command
├── README.md
├── SHA256SUMS.txt
├── manifest.json
└── payload/
    ├── clash-verge
    ├── adapter-manifest.json
    └── entitlements.plist
```

当前 `replace-v1` 格式携带约 43 MB 的预编译主程序，但不携带完整 App、Mihomo
sidecar、Web 资源或 Clash Verge 源码。后续可在不改变安装事务的情况下把 payload
换成二进制差分格式。

## 维护者生成命令

生成器会比较官方 App 与 Adapter App 的全部非补丁文件。只要 Adapter 构建额外
修改了其他资源，生成就会失败：

```bash
npm run adapter:patch:generate -- \
  --official-app "/path/to/official/Clash Verge.app" \
  --adapter-app "/path/to/adapter/Clash Verge.app" \
  --entitlements "/path/to/entitlements.plist" \
  --output "/path/to/new/Clash-Verge-2.5.1-Adapter-Unsigned-macos-arm64" \
  --patch-version "1.0.0-rc.1-unsigned.1"
```

生成后必须执行隔离测试、MCP 完整测试、`npm pack` 检查，并将 zip 的 SHA-256
作为独立 Release 元数据发布。不得把本机 Controller secret、Adapter token、
Profile 或订阅内容放进补丁包。
