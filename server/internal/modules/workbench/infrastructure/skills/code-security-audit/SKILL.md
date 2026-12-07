---
name: code-security-audit
description: Use when the user asks to "审计代码"/"代码审计"/"安全审计"/"audit code"/"security audit"/"渗透测试应用"/"漏洞验证"/"verify vulnerability"/"找漏洞"/"code review for security", or provides source code (Java/Kotlin, PHP, C/C++, .NET(C#), Go, Python, Rust and their frameworks — Spring/MyBatis/Shiro/Laravel/ThinkPHP/ASP.NET(Core)/Gin/Django/Flask/FastAPI/Actix/Axum/Qt/glibc/POSIX etc.) and/or a test URL for white-box source auditing, vulnerability discovery, PoC construction, live verification, and a Chinese security test report. Traces source→sink data flow and API/业务语义 across the full vuln surface (injection/RCE, memory corruption, auth/authz, sensitive data, deserialization, business state, API protocols, supply-chain, misconfiguration) plus language-specific classes, and analyzes whether existing code-level defenses can be bypassed. Covers all listed languages including Java (reuses the deeper java-security-audit reference library for Java-specific gadget chains and middleware); ideal for polyglot/mixed repos. The final Chinese report format is kept highly consistent with java-security-audit.
---

# 通用代码安全审计与漏洞验证 (Multi-Language Security Audit & Verification)

对 **Java/Kotlin、PHP、C/C++、.NET(C#)、Go、Python、Rust** 应用及其框架做**白盒源码审计 + 灰盒/黑盒漏洞验证**，产出**中文安全测试报告**。既覆盖**跨语言通用漏洞**，也覆盖**各语言/运行时特性漏洞**（如 Java 反序列化 gadget/SpEL、C/C++ 内存破坏、PHP 弱类型与变量覆盖、Go 并发与模板、Python 动态执行、.NET 反序列化、Rust `unsafe`/FFI）。

三阶段**按顺序执行**：

1. **审计** — 读源码，用 source→sink 数据流追踪 + 五条审计主线定位漏洞。
2. **验证** — 用户提供测试地址/可运行环境且授权时，构造**只读/无损** PoC 实测（证明危害即可，不修改目标数据、不落地后门）。
3. **报告** — 按 `templates/report-template.md` 输出中文报告，**格式与 `java-security-audit` 报告高度一致**（同一套章节结构、7 必备字段、严重等级口径、编号前缀、脱敏格式），无论审计的是哪种语言。

> ⚠️ 已取得源码不等于取得目标运行环境的攻击授权。**发包/运行 PoC 前必须单独确认目标授权与范围**（见 `references/08-verification.md`）；仅有源码时只做源码审计，标注"未运行时验证"。

## 何时使用

用户给 Java/Kotlin、PHP、C/C++、.NET、Go、Python、Rust 或混合/多语言（polyglot）的源码/仓库/片段要求找漏洞；给 URL+源码要求审计并验证；要求生成中文安全报告；或点名某类漏洞（"看有没有命令注入"、"查一下内存越界"、"审一下反序列化"）。

> **与 `java-security-audit` 的关系**：本技能覆盖**全部语言含 Java**，是多语言/混合仓库的统一入口，且报告格式与 java-security-audit 保持一致。审 **Java** 时，本技能通过 `references/lang-java.md` **复用** java-security-audit 的深度分类库（反序列化 gadget 链、fastjson autoType 版本表、Shiro/JWT、国产中间件未授权 RCE 等）。若是**纯 Java 单语言**且不需要跨语言统一报告，也可直接用 `java-security-audit`；二者报告格式相同，可无缝衔接。

## 阶段 0：信息收集与建模

> 拿到的是二进制/编译产物（`.exe`/`.dll`/`.so`/`.a`/Go 静态二进制/PHP opcache/pyc/.NET IL/PECOFF）时，先按 `references/00-methodology.md` 第 0 节反编译/反汇编还原可读代码或 IL 再审。配置文件、脚本源码（PHP/Python）通常是明文，优先读。

**用 Glob/Grep/Read，不要用 shell find/cat。** 建立项目画像，复制 `templates/project-profile.md` 作工作笔记：

1. **语言与运行时**：先判定主语言/次语言与运行时版本（Java JDK 版本/Spring Boot 形态、PHP-FPM/CLI、.NET Framework vs .NET Core/5+、CPython/PyPy、Go module、Rust edition、C/C++ 标准与编译器）。见 `references/frameworks.md`。
2. **构建/依赖**：读各语言依赖清单——Java `pom.xml`/`build.gradle*`；PHP `composer.json`/`composer.lock`；C/C++ `CMakeLists.txt`/`Makefile`/`conanfile`/`vcpkg.json`；.NET `*.csproj`/`packages.config`/`*.sln`；Go `go.mod`/`go.sum`；Python `requirements.txt`/`pyproject.toml`/`Pipfile.lock`；Rust `Cargo.toml`/`Cargo.lock`。提取确切版本 → 交第六类核对 CVE。
3. **框架/版本**：见 `references/frameworks.md`，识别 Web/RPC/序列化框架及版本——直接决定漏洞面。**别漏管理后台/中间件默认口令与未授权**。
4. **入口地图**：HTTP 路由（各框架注解/路由表）、CLI/参数、API/实时（GraphQL/WebSocket/gRPC）、RPC/反序列化、第三方回调（Webhook/支付/OAuth）、定时/启动、消息队列消费者、**C/C++ 还要包括：解析器/协议栈入口、文件/网络数据读入点、IPC/共享内存、setuid 程序参数与环境变量**。
5. **Source 清单**：见 `00-methodology.md` 第 2 节 + 各语言 reference（不同语言 source API 不同）。
6. **Sink 清单**：见各类 reference 的 sink 表 + 各语言 `lang-*.md`。
7. **安全上下文**：信任边界（公网/网关/应用/任务/MQ/缓存/DB/第三方/**本机进程与内核态**）、跨边界数据流。
8. **主体与资产**：Anonymous/普通用户/管理员/服务账号/第三方回调方、租户/组织边界、凭据来源；为密钥、个人信息、支付/订单、管理配置、**内存中的敏感缓冲区**标注敏感等级与允许读写范围。
9. **运行时变体**：语言运行时版本、编译选项（C/C++ 的 `-D_FORTIFY_SOURCE`/`-fstack-protector`/ASan、Go 的 `CGO_ENABLED`、.NET 的 target framework、Python 的解释器/沙箱）、部署 profile、网关/容器/K8s 覆盖；未知变体列为证据缺口。

画像（语言@版本、框架@版本、入口数、依赖、source/sink 候选、信任边界、主体/资产、配置与运行时变体）记入工作笔记，供后续阶段与 worker 引用。

## 阶段 1：分类审计

逐类排查。**每类的 source/sink/正则/误报排除在对应 reference**，按需读取（不要一次性全读进上下文）。通用类别 + 语言专项如下：

### 通用漏洞类别（跨语言）

| 类别 | Reference | 核心 |
|------|-----------|------|
| 01 注入 | `references/01-injection.md` | SQL/命令/代码执行(eval)/模板(SSTI)/LDAP/XPath/NoSQL/表达式/ORM 注入 |
| 02 认证授权 | `references/02-auth.md` | 硬编码凭证、认证绕过、未授权、水平/垂直越权、Session、JWT、OAuth、密码重置、验证码 |
| 03 敏感数据 | `references/03-sensitive-data.md` | 明文存储传输、日志泄露、弱加密、密钥、弱随机、TLS 校验绕过 |
| 04 输入验证/输出编码 | `references/04-input-validation.md` | XSS、路径遍历、文件上传/下载、反序列化、SSRF、XXE、CRLF |
| 05 业务逻辑/架构 | `references/05-business-logic.md` | 状态机/审批/额度不变量、竞态/幂等、CSRF、支付/退款/回调、重定向 |
| 06 依赖/供应链 | `references/06-dependencies.md` | 各语言依赖清单、CVE 比对、锁文件、typosquatting、构建供应链 |
| 07 内存安全(C/C++/Rust/FFI) | `references/07-memory-safety.md` | 溢出/UAF/double-free/越界/整数溢出/格式化字符串/竞态 TOCTOU/`unsafe` |
| 08 验证方法 | `references/08-verification.md` | 授权确认、无损 PoC、请求/响应证据、结论分级、二进制/本地程序验证 |
| 09 API 安全 | `references/09-api-security.md` | API 语义契约、对象/字段/功能授权、批量与多协议一致性、资源消耗、Webhook |
| 10 安全配置/部署 | `references/10-misconfiguration.md` | CORS、安全头、Cookie、调试端点、容器/K8s、编译加固选项 |
| 11 防护/绕过分析 | `references/11-bypass-analysis.md` | 黑名单/replace/正则/白名单/编解码顺序/各类型绕过、反序列化防护绕过 |

### 语言专项（按项目实际语言选读）

| 语言 | Reference | 特性漏洞重点 |
|------|-----------|--------------|
| Java/Kotlin | `references/lang-java.md` | SpEL/OGNL/EL 表达式注入、原生+组件反序列化 gadget 链、JNDI、MyBatis `${}`、Shiro/Spring Security 绕过、JWT、JNI；**复用 java-security-audit 深度库** |
| PHP | `references/lang-php.md` | 弱类型比较、变量覆盖、`include`/LFI/RFI、反序列化 POP 链、`phar://`、危险函数、`preg` /e |
| C/C++ | `references/lang-c-cpp.md` | 栈/堆溢出、UAF、double-free、越界读写、整数溢出、格式化字符串、`system`/`exec`、竞态 |
| .NET(C#) | `references/lang-dotnet.md` | `BinaryFormatter`/多态反序列化、反射、`Process.Start`、LDAP/XML、Razor/表达式、ViewState |
| Go | `references/lang-go.md` | `os/exec`、`text/template` vs `html/template`、路径清洗、SSRF、竞态、`unsafe`、`cgo` |
| Python | `references/lang-python.md` | `eval`/`exec`/`pickle`/`yaml.load`、命令注入、格式化字符串、SSTI(Jinja2)、路径遍历、`subprocess shell=True` |
| Rust | `references/lang-rust.md` | `unsafe` 块、FFI 边界、`unwrap`/panic、整数溢出、`Command`、依赖 RUSTSEC、逻辑漏洞 |

**首次审计前先读 `references/00-methodology.md`**（五条审计主线、安全上下文、置信度、误报排除和覆盖矩阵）。

每个疑似问题先标注一条或多条审计主线：

- **DATAFLOW**：source → path → sink → 净化/绕过 → 可达性；
- **AUTHZ**：主体 → 资源/租户 → 操作 → 服务端强制点；
- **STATE**：前置状态 → 转换条件 → 并发/幂等/防重放约束 → 后置状态；
- **CONFIG**：配置/profile → 信任边界/暴露面 → 运行时前提；
- **MEMORY**（C/C++/Rust unsafe、以及 Java JNI / Go cgo / Python-C 扩展 / .NET P-Invoke 等 FFI 边界）：分配 → 使用/释放 → 生命周期/边界/所有权 → 破坏后果（覆盖/泄露/执行流劫持）。

对 05、09 以及支付/第三方回调，额外建立"语义契约"：
`主体/租户 → 资源/操作 → 权威字段来源 → 前置状态 → 合法转换 → 业务不变量 → 副作用 → 幂等/并发 → 失败/补偿/ACK`。
必须跨入口对照；只读到单个 handler 或看到一个校验函数，不能直接判定流程安全。

记录格式见 `00-methodology.md` 第 8 节；缺少运行时配置或部署证据时写"源码无法判定"，不要写成已闭合的源码发现。

### 子代理并行审计（按规模和上下文预算决定）

只有在阶段 0 画像完成后，才根据语言数、模块数、入口数、代码量、共享依赖和上下文预算决定是否并行。小项目直接审计，大项目再按**语言、类别簇或模块**切片派发。

**按语言切片（多语言项目首选）**：每个 worker 领一门语言/一个服务，读通用 reference + 对应 `lang-*.md`。

**按类别簇切片（单语言大项目）**：

| Worker | 负责类别簇 | 侧重 |
|--------|-----------|------|
| W1 注入与执行 | 01 + 04 的文件/SSRF/XXE 子集 + 07(若 C/C++/FFI/JNI) + 反序列化 | 注入/RCE、内存破坏、反序列化 gadget/POP 链（Java gadget 链读 lang-java + java-security-audit 07） |
| W2 认证与逻辑 | 02 + 05 + 09 + 04 的 XSS 子集 | 越权、认证、业务状态机/支付回调、API 语义、XSS |
| W3 数据与配置 | 03 + 06 + 10 | 敏感数据、依赖 CVE/供应链、安全配置/部署 |

派发时给每个 worker：(a) **报告主责范围**，(b) 负责语言/类别/审计主线，(c) 阶段 0 画像，(d) 可只读回溯的共享依赖清单。范围是报告归属，不是绝对读取隔离。worker **只读不发包**，按协议返回结构化结果。派发提示词骨架见 `agents/audit-worker.md`。

**汇总去重**：

- **去重指纹 = `审计主线 + 漏洞类型 + 规范化危险位置 + source/入口指纹`**；数据流用 sink 文件:行/函数签名，权限流用主体-资源-操作强制点，状态流用业务聚合-事件-不变量-副作用，配置问题用配置键/profile，内存问题用分配点+使用/释放点+破坏类型。
- **公共代码**（基类/工具函数/宏/公共 handler）归到其自身位置一条，在"可达性"列出所有调用方。
- 同一指纹合并保留最完整证据并记录所有 worker 来源；矛盾时标 `needs_adjudication`，由主流程重新读取裁决。
- 合并后统一编号、置信度与严重等级口径，保留 `reviewed / not_applicable / blocked` 覆盖状态。
- worker 返回 `partial`/`blocked` 时把未覆盖范围和阻塞原因写入覆盖矩阵；不能把空 `findings` 当成"未发现问题"。

## 阶段 2：漏洞验证

**仅在用户提供测试地址/可运行环境且确认授权后执行**。完整方法、凭据矩阵、各类无损手法见 `references/08-verification.md`。要点：

1. 确认授权与范围（域名/IP/路径/主机白名单），只对范围内目标发包/运行。
2. 认证/越权/CSRF/业务流：先建 A/B/Admin/Anonymous 凭据矩阵（见 08）。
3. 对高/中置信度漏洞构造能证明危害的**只读 PoC**：SQL 注入读元数据；命令注入/SSRF/反序列化用 DNSLog/回连/`id`/`whoami`；内存破坏优先在本地隔离环境用崩溃/ASan/调试器证明可控（`EIP/RIP`、崩溃地址），**不**在生产投递利用、不写 shell、不做破坏性操作。
4. 完整记录 HTTP 请求/返回包或本地运行的输入/输出/崩溃证据，脱敏凭据字段。
5. 无法发包/运行则标注"仅源码确认，未运行时验证"，不得伪装成已验证。

## 阶段 3：输出中文报告

按 `templates/report-template.md` 生成，每条漏洞用 `templates/finding-snippet.md` 结构，**含 7 个必备字段**。默认写入当前工作目录下 `安全测试报告_<项目名>_<YYYY-MM-DD>.md`（用户指定路径时以用户为准），完成后用 present_files 交付。

**报告格式与 `java-security-audit` 高度一致（强制，无论审计哪种语言）**：同一套章节结构（0 授权声明含 0.1 测试账号与凭据处理 / 1 概述 / 2 风险概要含统计表+清单表+总体评价 / 3 漏洞详情 / 4 修复优先级 / 5 加固通用建议 / 6 附录）、同样的 7 必备字段、相同的严重等级判定口径、相同的编号前缀规则、相同的脱敏格式。多语言项目只是在既有表格中**新增"语言"列**、并按需启用"内存生命周期证据"子表，其余结构一律与 java-security-audit 对齐，保证 Java 与非 Java 报告读起来是同一套模板。

**7 个必备字段**：① 漏洞编号（带类别前缀如 `SQLI-001`、`MEM-001`）② 漏洞名称 ③ 产生原因/代码位置（根因+`文件:行号`+代码片段+source→sink+防护/绕过分析；05/09 另附业务语义证据；07 附内存生命周期证据）④ PoC ⑤ 测试环境验证结果 ⑥ 修复建议（代码级+配置级）⑦ 利用链（按需）。

## 重要原则

- **先读后判**：下结论前必须 Read，禁止凭文件名臆测；引用带 `文件:行号`。
- **语言感知**：同一类漏洞在不同语言 sink/防护不同（如命令注入在 PHP 是 `system/exec/``` `，Python 是 `os.system/subprocess(shell=True)`，Go 是 `exec.Command` + shell wrapper，C 是 `system/popen`）。判定必须结合语言与运行时。
- **降低误报**：识别框架/语言自带防护（参数化查询、`html/template` 自动转义、Rust 借用检查、编译加固）、已有过滤/白名单、不可达代码；区分理论风险与可利用漏洞。
- **防护判有效性**：见到 replace/黑名单/正则/白名单/编码/鉴权/限流，按 `11` 判是否可绕过。
- **只读验证优先**：PoC 以只读方式证明危害即可；内存破坏在隔离环境证明可控性即可，不投递生产利用。
- **真实记录**：失败如实写；源码推断不得伪装成运行时已验证。
- **范围克制**：只测授权范围；越界立即停止报告。
- **版本固定**：CVE 以依赖清单/锁文件确切版本为准，不臆测。

## 快速检查清单

- [ ] 读 `00-methodology.md`；阶段0 填 `project-profile.md`（语言/框架/版本/依赖/入口、五条审计主线、安全上下文和覆盖矩阵，**含中间件后台排查**）
- [ ] 判定主/次语言与运行时，按语言选读 `lang-*.md`
- [ ] 根据规模和上下文预算决定是否派 worker（按语言或类别簇切片）；按去重指纹合并
- [ ] 阶段1：逐类（01–11）按 DATAFLOW/AUTHZ/STATE/CONFIG/MEMORY 记录证据；05/09/支付回调补齐语义契约
- [ ] C/C++/Rust/FFI 项目必查 07 内存安全；各语言查 `lang-*.md` 特性漏洞；**Java 项目按 `lang-java.md` 跳读复用 java-security-audit 深度库（gadget 链/国产中间件）**
- [ ] 06 依赖 CVE + 供应链；反序列化/POP 链；09 API 授权与协议语义；10 配置基线；11 绕过有效性
- [ ] 阶段2：授权 → 凭据矩阵 → 无损 PoC → 记录 HTTP/运行证据
- [ ] 阶段3：按模板出报告，每条含 7 字段，present_files 交付

## 资源

- `references/00-methodology.md` — 方法论、数据流、五审计主线、置信度、误报排除（**先读**）
- `references/01`–`06`、`08`–`11` — 跨语言通用漏洞类别 source/sink、正则、PoC、绕过
- `references/07-memory-safety.md` — C/C++/Rust/FFI 内存安全专项
- `references/lang-java.md`、`lang-php.md`、`lang-c-cpp.md`、`lang-dotnet.md`、`lang-go.md`、`lang-python.md`、`lang-rust.md` — 各语言特性漏洞（`lang-java.md` 映射复用 `../java-security-audit/references/` 深度库）
- `references/frameworks.md` — 多语言框架识别与高危点速查（含各语言中间件/管理后台默认口令/未授权）
- `templates/project-profile.md` — 阶段0 画像与中间产物（派发 worker 时附带）
- `templates/report-template.md` / `finding-snippet.md` — 报告模板 / 单条漏洞模板
- `agents/audit-worker.md` — 并行审计子代理（只读、领范围、返回结构化发现）
