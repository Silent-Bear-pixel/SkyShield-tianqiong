# 第六类：第三方依赖与已知 CVE（跨语言）

目标：列出各语言依赖及**确切版本**，比对已知 CVE，评估使用方式是否触达漏洞代码路径。

---

## 6.1 提取依赖清单

**用 Read/Grep，不要臆测版本。** 优先读锁文件（版本最准）。

| 语言 | 依赖清单 | 锁文件 | 漏洞库/审计工具 |
|------|----------|--------|-----------------|
| PHP | `composer.json` | `composer.lock` | `composer audit`、FriendsOfPHP/security-advisories |
| Python | `requirements.txt`/`pyproject.toml`/`Pipfile`/`setup.py` | `poetry.lock`/`Pipfile.lock` | `pip-audit`、`safety`、PyPI Advisory DB / OSV |
| Go | `go.mod` | `go.sum` | `govulncheck`(官方，含可达性分析)、OSV |
| .NET | `*.csproj`/`packages.config`/`Directory.Packages.props` | `packages.lock.json` | `dotnet list package --vulnerable`、GitHub Advisory |
| C/C++ | `CMakeLists.txt`/`conanfile.txt`/`vcpkg.json`/系统包 | `conan.lock` | OSV、NVD、发行版 CVE（很多是系统库） |
| Rust | `Cargo.toml` | `Cargo.lock` | `cargo audit`(RUSTSEC)、`cargo deny` |

**传递依赖**常是真正引入漏洞的来源。建议让用户运行对应审计工具提供完整树；否则基于锁文件分析并标注"传递依赖未完全解析"。

---

## 6.2 高危组件 CVE 速查（按语言，非穷尽）

> 以项目中**确切版本**为准核对。判定"是否受影响"必须结合版本区间 + 是否实际调用易受攻击的功能。

### PHP
- **Laravel**：多个版本 debug 模式 RCE（Ignition CVE-2021-3129）、反序列化。
- **ThinkPHP**：2.x/3.x/5.x 多个 RCE（`invokeFunction`、`__construct` 链、`5.0.23` 等），中文项目高频。
- **Symfony**：`secret` 泄露、fragment、反序列化。
- **Composer** 自身、`phpseclib`、`guzzle`、`monolog`(SSRF gadget)、`swiftmailer`。
- **fastjson 无 PHP 版**；关注 `symfony/yaml`、`phpmailer`(CVE-2016-10033 命令注入)、`smarty`(SSTI)。

### Python
- **Django**：SQL 注入、账户接管、`is_safe_url` 绕过等按版本。
- **Flask/Werkzeug**：调试器 PIN RCE（暴露 `/console`）、旧版本问题。
- **PyYAML** `<5.1` 默认 `yaml.load` 任意执行（CVE-2017-18342）。
- **requests/urllib3**：证书/代理/重定向历史问题。
- **Jinja2**：SSTI 靠用法（非组件 CVE）。
- **Pillow**、**lxml**、**cryptography**、**celery**、**Pytorch/`torch.load`**(pickle) 各有 CVE。

### Go
- 标准库 `net/http`、`encoding/*` 偶有 CVE；用 `govulncheck` 精确判定可达性。
- **gin/echo/beego** 路由/绑定问题；**gorilla/websocket**；**text/template** 用法问题（非 CVE）。
- 供应链：`go.sum` 校验、GOPROXY 配置。

### .NET
- **Newtonsoft.Json** `TypeNameHandling` 多态反序列化 RCE。
- **`BinaryFormatter`/`NetDataContractSerializer`/`LosFormatter`/`ObjectStateFormatter`** 反序列化（微软已标记 obsolete/危险）。
- **System.Text.Encodings**、**log4net**(CVE-2018-1285 XXE)、**NLog**、**Microsoft.Data.SqlClient**。
- ASP.NET **ViewState**（`__VIEWSTATE` MAC 关闭或密钥泄露 → 反序列化 RCE）。

### C/C++（多为系统/网络库，影响面大）
- **OpenSSL**：Heartbleed(CVE-2014-0160)、多个内存/证书 CVE。
- **glibc**、**zlib**(CVE-2022-37434)、**libpng/libjpeg/libtiff/libwebp**(CVE-2023-4863 heap overflow)、**libxml2/libxslt**、**curl**、**FFmpeg**、**Boost**、**log4cxx**。
- **protobuf/gRPC C++**、**SQLite**。

### Rust
- 通过 **RUSTSEC** 数据库（`cargo audit`）；常见为 unsound（内存安全违背）、DoS、依赖 unmaintained。
- 关注 `openssl`/`ring` 绑定、`serde` 相关、含 `unsafe` 的解析 crate。

---

## 6.3 评估"使用方式安全性"

光有易受攻击版本不等于可利用，判断**漏洞代码路径是否可达**：

1. **是否引入运行时**（非仅 dev/test 依赖）。
2. **是否实际调用**触发漏洞的 API。
3. **输入是否用户可控**且能到达该 API。
4. **是否有缓解配置**（关危险开关、WAF）。

Go 的 `govulncheck` 直接做符号级可达性分析，是各语言里最省事的；其他语言需人工核对调用点。

输出每个受影响依赖：`组件@版本` → 命中 CVE → 是否可达（高/中/低）→ 触发条件 → 建议版本。

---

## 6.4 供应链与构建配置风险

- 依赖使用 HTTP 源、未知第三方源、dependency confusion（私有包名被公共仓库抢注）。
- 版本用范围/`latest`/`*`/动态版本。
- **Typosquatting**：包名看似官方但拼写异常（`python-requests` vs `requests`、`urllib` vs `urllib3`、npm/pip/cargo/composer 均有）。
- 构建脚本执行远程脚本（`curl | sh`）。
- 私服凭证/发布 token/签名密钥写入配置或 CI。
- 锁文件/SBOM 缺失。
- 镜像/CI 拉取不固定 tag（`latest`）。
```
grep -nE 'http://|LATEST|latest|\*|\^|~|version.*\+|repositories|registry|--index-url|GOPROXY'
grep -nE 'curl .*\| *sh|wget .*\| *(ba)?sh|iwr .*iex'
```
修复：固定版本与插件版本、可信源强制 HTTPS；启用锁文件、SBOM(CycloneDX/SPDX)、依赖 hash/签名校验；CI 密钥走 Secret 管理；防 dependency confusion（内部命名规范、源优先级、阻断未知包）。

---

## 6.5 修复建议通用模式
- 升级到官方修复版本（给出具体目标版本）。
- 无法升级：移除受影响功能 / 加缓解配置 / 移除 gadget / WAF。
- 建立 SCA 流程（各语言官方审计工具 + `Trivy`/`Snyk`/`OSV-Scanner` 持续监控）。
- 固定依赖/镜像版本，输出 SBOM，构建校验来源/签名/hash。

> 注：CVE 状态随时间更新。可联网时应核对最新 NVD/OSV/RUSTSEC/厂商公告确认版本区间与修复版本；离线时基于上述速查并标注"需联网核实最新 CVE"。**优先用 WebSearch 核对 `组件@版本 + CVE`**。
