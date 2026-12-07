---
name: java-security-audit
description: Use when the user asks to "审计Java代码"/"Java代码审计"/"audit Java code"/"Java安全审计"/"渗透测试Java应用"/"漏洞验证"/"verify vulnerability", or provides Java source (Spring/SpringBoot/MyBatis/Struts2/Shiro/Dubbo/Servlet/JSP/GraphQL/WebSocket/gRPC/MQ etc.) and/or a test URL for white-box source auditing, vulnerability discovery, PoC construction, live verification, and a Chinese security test report. Traces source→sink data flow and API/业务语义 across the full vuln surface (injection/RCE, auth/authz, sensitive data, deserialization, business state/payment callbacks, API protocols, supply-chain, misconfiguration) and analyzes whether existing code-level defenses can be bypassed.
---

# Java 代码审计与漏洞验证 (Java Security Audit & Verification)

对 Java 应用（Spring/SpringBoot/MyBatis/Struts2/Shiro/Dubbo/Servlet/JSP/GraphQL/WebSocket/gRPC/MQ 等）做**白盒源码审计 + 灰盒/黑盒漏洞验证**，产出**中文安全测试报告**。三阶段**按顺序执行**：

1. **审计** — 读源码，用 source→sink 数据流追踪法定位漏洞。
2. **验证** — 用户提供测试地址且授权时，构造**只读/无损** PoC 实测（证明危害即可，不修改目标数据）。
3. **报告** — 按 `templates/report-template.md` 输出中文报告。

> ⚠️由于已取得源码，代表获得了授权，可以对直接地址进行漏洞的验证。

## 何时使用

用户给 Java 源码/仓库/片段要求找漏洞；给 URL+源码要求审计并验证；要求生成中文安全报告；或点名某类漏洞（"找反序列化链"、"看有没有 SQL 注入"）。

## 阶段 0：信息收集与建模

> 拿到的是 jar/war/class 编译产物时，先按 `references/00-methodology.md` 第 0 节解包+反编译还原源码再审。配置文件是明文，优先读。

**用 Glob/Grep/Read，不要用 shell find/cat。** 建立项目画像，复制 `templates/project-profile.md` 作工作笔记：

1. **构建/依赖**：读 `pom.xml`/`build.gradle*`，提取依赖与确切版本 → 交第六类核对 CVE。
2. **框架/版本**：见 `references/frameworks.md`，识别 Spring/MyBatis/Shiro/Fastjson/Struts2 等及版本——直接决定漏洞面。**别漏国产中间件/管理后台**（Nacos/XXL-JOB/RuoYi/Druid/Spring Boot Admin/Apollo/RocketMQ 等）——默认口令/未授权/已知 RCE 是中文 Java 审计最高频入口，见 `frameworks.md` 末节。
3. **入口地图**：HTTP（`@*Mapping`/`HttpServlet`/Struts2 Action/JAX-RS）、API/实时（GraphQL/WebSocket/gRPC）、RPC/反序列化（Dubbo/RMI/JNDI/`readObject`/MQ 消费者）、第三方回调（Webhook/支付/OAuth）、定时启动（`@Scheduled`/`CommandLineRunner`）。对订单、账户、退款、优惠券等聚合，把创建/查询/修改/确认/取消/回调/补偿/管理入口归并到同一业务流程。
4. **Source 清单**：`@RequestParam`/`@PathVariable`/`@RequestBody`/`getParameter`/`getHeader`/Cookie/文件名/反序列化字节流/MQ 消息/Webhook 字段/第三方响应/DB 二次污染等。
5. **Sink 清单**：见各类 reference 的 sink 表。
6. **安全上下文**：记录公网/网关/应用/任务/MQ/缓存/数据库/第三方之间的信任边界，以及跨边界的数据流。
7. **主体与资产**：记录 Anonymous/普通用户/管理员/服务账号/第三方回调方、租户/组织边界和认证凭据来源；为密钥、个人信息、支付/订单、管理配置等资产标注敏感等级与允许的读写范围。
8. **运行时变体**：记录 JDK、Maven/Gradle profile、环境变量、网关/容器/Kubernetes 覆盖配置；未知变体必须列为证据缺口。

画像（框架@版本、入口数、依赖、source/sink 候选、信任边界、主体/资产、配置文件和运行时变体）记入工作笔记，供后续阶段与 worker 引用。

## 阶段 1：分类审计

逐类排查。**每类的 source/sink/正则/误报排除在对应 reference**，按需读取（不要一次性全读进上下文）：

| 类别 | Reference | 核心 |
|------|-----------|------|
| 01 注入 | `references/01-injection.md` | SQL/命令/LDAP/XPath/表达式(SpEL/OGNL/EL)/NoSQL/JNDI/SSTI/脚本 |
| 02 认证授权 | `references/02-auth.md` | 硬编码凭证、认证绕过、未授权、水平/垂直越权、Session、JWT |
| 03 敏感数据 | `references/03-sensitive-data.md` | 明文存储传输、日志泄露、弱加密、密钥、弱随机、TLS 校验绕过 |
| 04 输入验证/输出编码 | `references/04-input-validation.md` | XSS、路径遍历、文件上传/下载、反序列化、SSRF、XXE |
| 05 业务逻辑/架构 | `references/05-business-logic.md` | 业务语义契约、状态机/审批/额度不变量、竞态/幂等/补偿、CSRF、支付/退款/回调 |
| 06 依赖/供应链 | `references/06-dependencies.md` | 依赖清单、CVE 比对、使用方式、构建/仓库/锁文件/SBOM |
| 07 反序列化(专项) | `references/07-deserialization.md` | 组件识别、漏洞函数、gadget chain、版本绕过、防护绕过 |
| 08 验证方法 | `references/08-verification.md` | 授权确认、无损 PoC、请求/响应证据、结论分级 |
| 09 API 安全 | `references/09-api-security.md` | API 语义契约、对象/字段/功能授权、批量与多协议一致性、资源消耗、Webhook |
| 10 安全配置/部署 | `references/10-security-misconfiguration.md` | CORS、安全头、Cookie、Actuator/Swagger、Host 头、TLS、容器/K8s |
| 11 防护/绕过分析 | `references/11-bypass-analysis.md` | 黑名单/replace/正则/白名单/编解码顺序/各类型绕过、反序列化防护绕过 |

**首次审计前先读 `references/00-methodology.md`**（四条审计主线、安全上下文、置信度、误报排除和覆盖矩阵）。

每个疑似问题先标注一条或多条审计主线：

- **DATAFLOW**：source → path → sink → 净化/绕过 → 可达性；
- **AUTHZ**：主体 → 资源/租户 → 操作 → 服务端强制点；
- **STATE**：前置状态 → 转换条件 → 并发/幂等/防重放约束 → 后置状态；
- **CONFIG**：配置/profile → 信任边界/暴露面 → 运行时前提。

对 05、09 以及支付/第三方回调，额外建立“语义契约”：
`主体/租户 → 资源/操作 → 权威字段来源 → 前置状态 → 合法转换 → 业务不变量 → 副作用 → 幂等/并发 → 失败/补偿/ACK`。
必须跨入口（单条/批量/管理端/MQ/定时/GraphQL/WS/gRPC/回调）对照；只读到单个 Controller 或看到一个校验函数，不能直接判定流程安全。

记录格式见 `00-methodology.md` 第 8 节；缺少运行时配置或部署证据时写“源码无法判定”，不要把它写成已闭合的源码发现。

### 子代理并行审计（按规模和上下文预算决定）

只有在阶段 0 画像完成后，才根据模块数、入口数、代码量、共享依赖数量和上下文预算决定是否并行；“入口超过 ~15 个”只能作为参考，不是强制阈值。小项目直接审计，大项目再按类别簇或模块切片派发。

**标准 3 分法（仅在按类别簇切片合适时使用）**：

| Worker | 负责类别簇 | 侧重 |
|--------|-----------|------|
| W1 注入与执行 | 01 + 07 + **04 的文件/SSRF/XXE 子集** | 注入/RCE、表达式、反序列化 gadget、**路径遍历、任意文件上传/下载/读取、SSRF、XXE** |
| W2 认证与逻辑 | 02 + 05 + 09 + **04 的 XSS 子集** | 越权、认证、业务状态机/支付回调、API 对象/字段/多协议语义、**XSS（反射/存储/DOM）** |
| W3 数据与配置 | 03 + 06 + 10 | 敏感数据、依赖 CVE/供应链、安全配置/部署 |

> **04 不含糊处理**：采用类别簇切片时，04 拆成两半固定归属——**文件类(路径遍历/上传/下载/读取)+SSRF+XXE 归 W1**，**XSS 归 W2**。两个 worker 都读 `references/04-input-validation.md`，各取自己那半。若模块内调用链高度内聚、跨类别问题更多，则优先按模块/包路径切；无论采用哪种方式，都必须保留共享依赖的只读回溯规则。11 作为公共绕过补充，08 是验证规范，不单独派发。

派发时给每个 worker：(a) **报告主责范围**，(b) 负责类别/审计主线，(c) 阶段 0 画像，(d) 可只读回溯的共享依赖清单。范围是报告归属，不是绝对读取隔离；为闭合调用链，worker 可读取共享鉴权配置、基类、DTO、Mapper、AOP、父接口和必要的调用方，但不把这些公共文件重复归属给多个 worker。worker **只读不发包**，按 worker 协议返回结构化结果。

**派发提示词骨架**（每次派生 worker 时按此填充，避免临场遗漏要素）：

```
你是 java-audit-worker（只读审计子代理）。
- 主责范围：<模块/包/文件清单>
- 负责类别/审计主线：<如 01+07+04 的文件/SSRF/XXE 子集；DATAFLOW 为主>
- 项目画像：<阶段0画像要点，或画像文件路径>
- 可只读回溯的共享依赖：<BaseController/Util/AOP/Mapper 基类/鉴权配置清单>
- 规则文件：先读 java-security-audit/references/00-methodology.md 与你负责类别的 reference
- 返回要求：严格按 java-security-audit/agents/java-audit-worker.md 的 JSON 协议（schema_version 1.1）输出；
  无发现也要显式返回空 findings + 覆盖状态（reviewed/not_applicable/blocked）；只读不发包，verification 只用 source_only/runtime_required。
```

**汇总去重**：

- **去重指纹 = `审计主线 + 漏洞类型 + 规范化危险位置 + source/入口指纹`**；数据流问题使用 sink 文件:行号/方法签名，权限流使用主体-资源-操作强制点，状态流使用业务聚合-事件/转换-不变量-副作用位置，配置问题使用配置键/profile/暴露面。支付成功、退款、撤销等事件即使共用同一回调方法，也不能因位置相同而合并；source、主体、状态或配置上下文不同的发现分别保留。
- **公共代码**（`BaseController`/`*Util`/AOP/Mapper 基类）归到 sink 自身位置一条，在"可达性"列出所有调用方，不为每个调用方各报一条。
- 同一指纹合并时保留最完整证据，并记录所有 worker 来源；发现之间存在矛盾时不得静默覆盖，标记 `needs_adjudication`，由主流程重新读取证据后裁决。
- 合并后统一编号、统一置信度与严重等级口径，并保留 `reviewed / not_applicable / blocked` 覆盖状态。
- worker 返回 `partial` 或 `blocked` 时，主流程必须把未覆盖范围和阻塞原因写入覆盖矩阵；不能把空 `findings` 当成“未发现问题”。

## 阶段 2：漏洞验证

**仅在用户提供测试地址且确认授权后执行**。完整方法、凭据矩阵、各类无损手法见 `references/08-verification.md`。要点：

1. 确认授权与范围（域名/IP/路径白名单），只对范围内目标发包。
2. 认证/越权/CSRF/业务流：先建 A/B/Admin/Anonymous 凭据矩阵（见 08）。
3. 对高/中置信度漏洞构造能够证明危害的**只读 PoC**：SQL 注入优先读 `database()`/`user()`/`version()` 等元数据；其他类型可用读文件、DNSLog/HTTP 外带、受控回连、布尔/延时/`id` 等。**禁止** `DROP`/`UPDATE`/`DELETE`/`INSERT`、写业务数据、落 webshell、破坏性系统命令。
4. 完整记录 HTTP 请求包/返回包，保留测试参数与脱敏凭据字段。
5. 无法发包则标注"仅源码确认，未运行时验证"，不得伪装成已验证。

## 阶段 3：输出中文报告

按 `templates/report-template.md` 生成，每条漏洞用 `templates/finding-snippet.md` 结构，**含 7 个必备字段**。默认写入当前工作目录下 `安全测试报告_<项目名>_<YYYY-MM-DD>.md`（用户指定路径时以用户为准），完成后用 present_files 交付。

**7 个必备字段**（详细结构与示例见 `templates/finding-snippet.md`）：① 漏洞编号（带类别前缀如 `SQLI-001`）② 漏洞名称 ③ 产生原因/代码位置（根因+`文件:行号`+代码片段+source→sink+防护/绕过分析；05/09 另附业务语义证据）④ PoC（HTTP 报文 + curl 双格式）⑤ 测试环境验证结果（请求包/返回包，保留参数与脱敏凭据；认证类附凭据矩阵；未验证注明原因）⑥ 修复建议（代码级+配置级）⑦ 利用链（按需）。

## 重要原则

- **先读后判**：下结论前必须 Read，禁止凭文件名臆测；引用带 `文件:行号`。
- **降低误报**：识别框架自带防护（MyBatis `#{}`、Spring 参数化、自动转义）、已有过滤/白名单、不可达代码；区分理论风险与可利用漏洞。
- **防护判有效性**：见到 replace/黑名单/正则/白名单/编码/鉴权/限流，按 `11` 判是否可绕过，不要只写"已有过滤"。
- **只读验证优先**：PoC/payload 以只读方式证明危害即可（如 SQL 读库名/当前库用户、路径遍历读标志文件、盲注外带探针）；不 DROP、不 rm、不改他人或业务数据，不做破坏性写操作。
- **真实记录**：失败如实写；源码推断不得伪装成运行时已验证。
- **范围克制**：只测授权范围；越界（SSRF 打内网、跳第三方）立即停止报告。
- **版本固定**：CVE 以 pom/gradle 确切版本为准，不臆测。

## 快速检查清单

- [ ] 读 `00-methodology.md`；阶段0 填 `project-profile.md`（框架/版本/依赖/入口、四条审计主线、安全上下文和覆盖矩阵，**含国产中间件后台排查**）
- [ ] 根据规模和上下文预算决定是否派 worker；派发主责范围、共享依赖回溯清单和结构化返回协议，按去重指纹合并
- [ ] 阶段1：逐类（01–07、09–11）按 DATAFLOW/AUTHZ/STATE/CONFIG 记录证据；05/09/支付回调必须补齐语义契约、跨入口对照、不变量、幂等/并发和失败补偿
- [ ] 06 依赖 CVE + 供应链；07 gadget chain；09 API 对象/字段/功能授权与协议语义；05 状态机/金额/退款不变量与回调链；10 配置基线；11 绕过有效性
- [ ] 阶段2：授权 → 凭据矩阵 → 无损 PoC → 记录 HTTP 请求/返回包
- [ ] 阶段3：按模板出报告，每条含 7 字段

## 资源

- `references/00-methodology.md` — 方法论、数据流、置信度、误报排除（**先读**）
- `references/01`–`07` — 各漏洞类别 source/sink、正则、PoC、gadget/版本绕过
- `references/08-verification.md` — 验证、PoC、HTTP 报文、凭据矩阵、API/业务/支付回调的隔离与无损验证手法
- `references/09`–`11` — API 安全 / 安全配置部署 / 防护绕过分析
- `references/frameworks.md` — 框架识别与高危点速查（含国产中间件/管理后台：Nacos/XXL-JOB/RuoYi/Druid 等默认口令与未授权 RCE）
- `templates/project-profile.md` — 阶段0 画像与中间产物（派发 worker 时附带）
- `templates/report-template.md` / `finding-snippet.md` — 报告模板 / 单条漏洞模板
- `agents/java-audit-worker.md` — 并行审计子代理（只读、领范围、返回结构化发现）
