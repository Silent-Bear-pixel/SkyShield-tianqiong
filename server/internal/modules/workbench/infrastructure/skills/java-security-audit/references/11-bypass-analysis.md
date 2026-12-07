# 第十一类：简单防护与绕过分析

本文件用于评估代码里已有的简单防护是否真正有效。审计时不要只写"有过滤/无过滤"；必须判断该防护是否在正确位置、正确上下文、正确顺序执行，是否可被编码、大小写、二次解析、路径规范化、协议差异或业务状态绕过。

---

## 11.1 通用判定流程

对每个 source→sink 链路上的防护点，按顺序回答：

1. **防护位置**：过滤/校验发生在 source 进入 sink 之前吗？是否存在过滤后又拼接/解码/转换？
2. **防护对象**：校验的是最终使用的变量，还是中间变量/原始请求参数？
3. **防护语义**：防的是当前 sink 的上下文吗？SQL、HTML、JS、URL、路径、Shell 参数不能共用同一种转义。
4. **防护完整性**：白名单是否精确，正则是否锚定，是否覆盖大小写、编码、Unicode、分隔符、协议和重定向？
5. **二次处理**：校验之后是否还有 URL decode、HTML decode、JSON/XML 解析、路径 normalize、模板渲染、数据库读取后二次使用？
6. **框架差异**：网关、Filter、Security、Controller、Servlet 容器、反向代理对路径/编码/header 的解析是否一致？

输出时使用固定结论之一：
- **有效防护**：防护位于 sink 前、语义匹配、白名单严格、无二次解析绕过。
- **可绕过防护**：存在明确绕过条件或常见绕过面。
- **防护不足/待验证**：源码显示有防护，但缺少上下文或运行时行为确认。
- **无防护**：未发现有效过滤、编码、参数化或鉴权。

---

## 11.2 黑名单与字符串替换

### 高风险写法
```
input.replace("../", "")
input.replace(";", "")
input.replace("<script>", "")
if (url.contains("127.0.0.1")) reject
if (cmd.contains("&")) reject
if (fileName.indexOf("..") >= 0) reject
```

### 常见绕过
- 单次替换：`....//` → 替换后变成 `../`。
- 大小写：`<ScRiPt>`、`JaVaScRiPt:`。
- 编码：`%2e%2e%2f`、双编码 `%252e%252e%252f`、Unicode、HTML 实体。
- 同义分隔符：Windows `\`、URL `//`、路径 `;/`、换行、制表符。
- Shell：`;` 被过滤但 `|`、`&&`、`||`、换行、`$()`、反引号仍可执行。
- URL：过滤 `127.0.0.1` 但可用十进制/八进制/十六进制 IP、IPv6、`localhost.`、DNS rebinding。

### 判定
黑名单或 `replace` 只能作为纵深防护，不能作为主要安全边界。若到达高危 sink，默认标"防护不足/可绕过"，除非还有严格白名单或上下文安全 API。

---

## 11.3 正则校验

### 高风险写法
```
Pattern.compile("[a-z0-9_]+").matcher(input).find()
input.matches(".*\\.jpg")
url.matches("https?://.*example.com.*")
```

### 检查点
- 是否使用 `matches()` 或锚定 `^...$`，而不是 `find()`。
- 是否限制长度，防 ReDoS。
- 是否明确字符集和大小写。
- 是否在 URL decode / path normalize / JSON parse 之后再校验最终值。
- 是否把业务枚举写成自由正则；排序字段、表名、状态流转应使用枚举/映射。

### 常见绕过
- 未锚定：`abc<script>` 命中 `[a-z]+`。
- 后缀绕过：`shell.jsp.jpg`、`a.jpg/../shell.jsp`、`a.jpg%00.jsp`（老环境）。
- 域名绕过：`https://example.com.evil.com`、`https://evil.com@example.com`、`https://example.com@evil.com`。
- ReDoS：复杂嵌套量词对长输入造成 CPU 消耗。

---

## 11.4 白名单是否真的有效

### 有效白名单特征
- 使用固定枚举、Map 映射或 switch，而不是用户输入原样通过。
- 对 URL 使用精确 host allowlist，并解析后校验所有 A/AAAA 记录。
- 对文件名只允许 basename，不允许路径分隔符。
- 对排序字段/表名使用服务端映射：`sort=name` → `ORDER BY user_name`。
- 对上传文件使用扩展名白名单 + 魔术字节/真实 MIME + 存储在 Web 根外。

### 伪白名单
- `endsWith("example.com")`：可被 `badexample.com` 绕过。
- `contains("trusted")`：只检查子串。
- 白名单校验变量 A，但 sink 使用变量 B。
- 校验原始 URL，但 HTTP 客户端跟随重定向到未校验地址。

---

## 11.5 编码、解码与规范化顺序

### 风险模式
- 先过滤后解码：`filter(raw)` → `URLDecoder.decode(raw)` → sink。
- 校验路径字符串后再 `normalize()` 或文件系统自动解析。
- HTML escape 后拼入 JavaScript 字符串上下文。
- URL encode 仅编码 query，但用户控制完整 URL 或 host。
- JSON/XML 解析后产生新的字段进入 sink。

### 审计动作
```
grep -nE 'URLDecoder|UriUtils|HtmlUtils|StringEscapeUtils|URLEncoder|decode|encode|normalize|canonical|getCanonicalPath'
grep -nE 'replaceAll|replace\(|matches\(|Pattern\.compile|contains\(|startsWith|endsWith'
```

### 判定
安全顺序通常是：解析/解码/规范化 → 校验最终语义值 → 使用安全 API。顺序反了通常可绕过。

---

## 11.6 各漏洞类型重点绕过面

| 类型 | 简单防护 | 绕过/判断重点 |
|------|----------|---------------|
| SQLi | 过滤 `'`、`--`、空格 | 数字型、注释变体、大小写、编码、二次注入；根本修复应参数化/白名单 |
| 命令注入 | 过滤 `;` | `|`、`&&`、换行、`$()`、反引号、参数注入；根本修复是不进 shell、参数数组+白名单 |
| XSS | 过滤 `<script>` | 事件属性、SVG、大小写、HTML 实体、JS/URL 上下文；根本修复是上下文输出编码/CSP |
| 路径遍历 | 过滤 `../` | `..\`、双写、双编码、绝对路径、符号链接、ZipSlip；根本修复是 normalize/canonical 后前缀校验 |
| 上传 | 黑名单后缀 | 双扩展、大小写、MIME 伪造、Web 根执行、解析差异；根本修复是白名单+魔术字节+随机名+不可执行目录 |
| SSRF | 过滤 localhost/IP 字符串 | IP 编码、IPv6、DNS rebinding、302、userinfo、Punycode；根本修复是解析后 IP 校验+出网代理 |
| XXE | 过滤 `<!DOCTYPE` 字符串 | 大小写/编码/间接 OOXML/SVG；根本修复是解析器禁 DTD/外部实体 |
| 反序列化 | 黑名单类名 / ObjectInputFilter 黑名单 / Fastjson safeMode 半开 | 黑名单不全、期望类(expectClass)绕过、`SignedObject` 二次套娃、autoType 显式开启、PTV 放行宽基类；根本修复是白名单收敛到具体类或改 JSON-only（详见 11.9） |
| 认证授权 | 前端隐藏按钮 | 直接请求接口；根本修复是服务端鉴权/对象归属校验 |
| CSRF | 仅查 Referer | Origin 缺失、SameSite 差异、子域；根本修复是 CSRF token + SameSite |
| 重定向 | `startsWith("/")` | `//evil.com`、`\evil`、编码、CRLF；根本修复是相对路径规范化或精确白名单 |

---

## 11.7 何时降级为误报

可以降级或排除的情况：
- 使用上下文安全 API：PreparedStatement、MyBatis `#{}`、JPA `setParameter`。
- 严格枚举/Map 映射，用户输入不直接进入 sink。
- 路径经 `toRealPath`/`getCanonicalPath` 后校验在固定根目录下，并拒绝符号链接逃逸。
- URL 经过标准解析，协议/host allowlist 与解析后 IP 校验都在最终请求前执行，并禁止或重校验跳转。
- XSS 输出位置由模板默认转义，且未使用 `th:utext`、`v-html`、`innerHTML` 等危险 sink。

即使降级，也要在备注中写清"为什么防护有效"，不要只写"已有过滤"。

---

## 11.8 报告输出要求

每个存在防护代码的发现，都要补充：

```
现有防护:
  <文件:行号> 使用了哪些过滤/白名单/编码/鉴权/限流。
绕过分析:
  有效 / 可绕过 / 防护不足 / 待运行时验证。
  说明依据：上下文是否匹配、顺序是否正确、是否有二次解析、可用哪些绕过类别。
结论影响:
  防护有效则降置信度或排除；防护可绕过则保留漏洞并说明可利用前提。
```

若未发现任何防护，写"未发现有效防护"，不要空着。

---

## 11.9 反序列化防护绕过面（专项）

反序列化是"加了防护仍最常被绕过"的类别。审计到代码里**已有反序列化防护**时，按下面逐项判定，不要看到防护就降为误报。组件链与版本细节见 `07-deserialization.md`（7.4 Fastjson 版本表、7.5 组件 gadget 速查）。

### 11.9.1 判定流程

1. **防护类型**：是白名单还是黑名单？黑名单（含 ObjectInputFilter 黑名单、组件自带 denyList）**默认按可绕过处理**。
2. **覆盖范围**：防护是全局生效还是只在部分入口/部分 parser 实例？常见"半开"等于没开。
3. **是否仍可达危险类型**：动态类型（autoType / defaultTyping / 任意类注册）是否被**显式打开**抵消了防护？
4. **类路径 gadget**：即使防护收窄，类路径上若仍有可用链（CC/CB/c3p0/Rome 等），且白名单含宽基类，仍可能绕过。
5. **二次反序列化**：`SignedObject`、嵌套对象、`Hessian SignedObject` 等可把被禁链包到第二层绕过单层过滤。

### 11.9.2 各防护机制绕过要点

- **JDK `ObjectInputFilter` / JEP290 / `jdk.serialFilter`**
  - 黑名单模式（`!com.foo.Evil`）只封已知类，新 gadget/未列类绕过。
  - 未设 `maxdepth`/`maxrefs`，或无 `!*` 兜底拒绝 → 白名单不闭合。
  - 只在单个流上设 filter，其他反序列化入口未覆盖。

- **Fastjson `safeMode` / 关 autoType**（详见 07 的 7.4）
  - 仅在自建 `ParserConfig`/`JSONReader` 实例开，全局 `getGlobalInstance().setSafeMode(true)` 未调用。
  - JVM 参数 `-Dfastjson.parser.safeMode=true` 未在生产启动项真正设置。
  - 业务因多态需求显式 `SupportAutoType` → 抵消 safeMode。
  - 版本 < 1.2.83 且 autoType 可达：默认"可绕过/高危"。

- **Jackson `PolymorphicTypeValidator`**
  - `allowIfBaseType(Object.class)` 或放行 `java.*`/宽包前缀 = 白名单形同虚设。
  - 只按基类放行（`BasicPolymorphicTypeValidator.allowIfSubType("com.")`）仍可能被同前缀 gadget 绕过。
  - 仍在用 `enableDefaultTyping()`（已废弃且危险）。

- **XStream**
  - 黑名单 / `denyTypes` 滞后于新链。
  - `AnyTypePermission` = 全开；只有 `NoTypePermission.NONE` + 显式白名单才有效。

- **SnakeYAML**
  - 只有 `new Yaml(new SafeConstructor())` 安全；`new Yaml(new Constructor(Type.class))` 仍可能被指定类型构造绕过；2.x 默认安全但显式换回 `Constructor` 即危险。

- **Hessian/Hessian2**
  - 黑名单不全；`SignedObject` 二次反序列化套娃绕过单层过滤。

- **Kryo**
  - `setRegistrationRequired(false)` 允许任意类 → 防护缺失；须 `true` + 注册白名单。

### 11.9.3 结论口径

- 白名单收敛到**具体业务类**、或改用 JSON-only/Protobuf 等**数据-only 格式**、或对不可信数据完全不反序列化 → 可判"有效防护"，降置信度或排除，但要写清依据。
- 黑名单、半开 safeMode、宽 PTV、`registrationRequired=false`、版本过旧 → 判"可绕过/防护不足"，保留漏洞并在报告"绕过分析"写明可利用前提（需要哪个 gadget 库、是否出网、目标 JDK 限制）。
