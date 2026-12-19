# github_fix_kit

Windows GitHub 网络修复工具箱。工具只使用 Python 标准库与 Windows 自带命令，不安装第三方依赖。

## 文件说明

| 文件 | 作用 |
| --- | --- |
| `diagnose.py` | 诊断 DNS、hosts、443/TCP/TLS、本地代理，不修改任何配置 |
| `fix_hosts.py` | 拉取并逐个验证候选 IP，备份后只更新 GitHub 相关 hosts 记录 |
| `refresh_hosts.ps1` | Windows 一键入口，自动请求 UAC 提权并执行诊断 → 修复 → 验证 |
| `run_all.py` | 流程编排入口：诊断 → 修复 → 验证 |
| `verify.py` | 连续多轮验证 GitHub 连通性（TLS 证书校验开启） |
| `common.py` | 共享库（路径、DNS、TLS 探测、hosts 安全读写） |
| `README.md` | 本说明 |
| `LICENSE` | MIT 许可证 |
| `.gitignore` | Git 忽略规则 |

## 快速开始

在本目录（包含 `refresh_hosts.ps1` 的目录）打开 PowerShell：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\refresh_hosts.ps1
```

说明：

- 脚本会自动弹出 UAC，在新管理员窗口中完成修复；当前窗口不是管理员也可以直接运行。
- 不想提权、只预览 hosts 变更：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\refresh_hosts.ps1 -DryRun
```

- 只诊断、不修改 hosts：

```powershell
py -3 diagnose.py
```

- 分步执行：

```powershell
py -3 diagnose.py
py -3 fix_hosts.py --dry-run
py -3 fix_hosts.py            # 需要管理员
py -3 verify.py --rounds 3
py -3 run_all.py --dry-run
```

## 常用参数

`fix_hosts.py`：

- `--dry-run`：只展示将要写入的差异，不修改 hosts，也不需要管理员。
- `--hosts-file <path>`：指定 hosts 文件（用于测试或离线恢复），不修改系统 hosts。
- `--timeout <秒>`：单个候选 IP 的探测超时，默认 6。

`verify.py`：

- `--rounds N`：验证轮数，默认 3。
- `--interval 秒`：轮次间隔，默认 2。
- `--timeout 秒`：单次探测超时，默认 8。
- `--domains a,b,c`：自定义验证域名。

说明：`verify.py` 会把系统解析到的**所有 IP** 逐个尝试；只要其中任意一个 IP 通过 TCP + TLS 证书校验 + HTTP 验证，该域名本轮即算成功。全部 IP 都失败时，本轮才判定失败。

`run_all.py`：

- `--dry-run`：修复阶段只预览，不写 hosts。
- `--skip-diagnose` / `--skip-fix` / `--skip-verify`：跳过对应阶段。
- `--rounds` / `--interval` / `--timeout`：透传给验证阶段。

### 补充说明

- `--dry-run` 只表示不写入 hosts；诊断、候选 IP 探测与验证阶段仍会进行真实网络访问。如果当前网络不可用，验证阶段可能失败，但 dry-run 不会修改 hosts。
- 写入 hosts 时，候选 IP 只要 HTTP 响应状态在 200~499 之间即视为可用；最终 `verify.py` 更严格，要求 HTTP 200~399 才算成功。

## 使用须知

- 本工具**仅修复 GitHub 核心域名**（`github.com`、`api.github.com`、`raw.githubusercontent.com`）的 hosts 记录。
- 本工具**不绕过 TLS 校验**：每个候选 IP 都必须通过真实 TLS 握手与证书校验，校验不通过不会被写入。
- 本工具**不关闭系统代理**，也不会修改任何代理设置。
- 请**遵守当地网络规定**，仅在合法合规的前提下使用本工具，自行承担使用风险。

## 安全设计

- 只修改托管块中的 `github.com`、`api.github.com`、`raw.githubusercontent.com`，块外内容原样保留。
- 每个候选 IP 都必须通过 TCP 443 + TLS（SNI 与证书校验）+ HTTP 验证后才会写入。
- 写入前在 hosts 同目录生成时间戳备份（`hosts.github-fix-kit.<时间>.bak`）。
- 使用同目录临时文件 + 原子替换写入；重复运行结果幂等。
- 默认只接受公网 IP，避免把内网/保留地址写进 hosts。
- 所有脚本按自身所在目录定位文件，不依赖旧工作区路径。

## 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 成功（或 dry-run 完成） |
| `1` | 一般失败（脚本缺失、读写失败、验证未通过等） |
| `2` | 需要管理员权限，hosts 尚未写入 |
| `3` | 没有任何通过验证的候选 IP，也没有可保留的旧映射 |

## 已知限制与排查

- 如果某个域名在所有直连 IP 上 TCP 通但 TLS 被重置，hosts 无法绕过，需要代理/VPN。`diagnose.py` 会明确标出。
- `raw.githubusercontent.com` 的 IPv4 被重置、IPv6 可用时，`fix_hosts.py` 会优先写入验证通过的 IPv6 地址。
- 本机没有可用 IPv6 时，hosts 的 IPv6 记录可能导致解析慢；请以 `verify.py` 结果为准。
- 若使用自定义 `--hosts-file`，不会刷新系统 DNS 缓存。
- 运行环境：Windows + Python 3.8 及以上（可使用 `py -3`、`python` 或 `python3`）。
