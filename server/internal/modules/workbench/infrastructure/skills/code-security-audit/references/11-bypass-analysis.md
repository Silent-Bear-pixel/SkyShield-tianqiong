# 第十一类：简单防护与绕过分析（跨语言）

评估代码里已有防护是否真正有效。审计时不要只写"有过滤/无过滤"；必须判断防护是否在正确位置、正确上下文、正确顺序执行，是否可被编码、大小写、二次解析、路径规范化、协议差异、类型混淆或业务状态绕过。

---

## 11.1 通用判定流程
对每个 source→sink 链路上的防护点，按顺序回答：
1. **防护位置**：过滤/校验在 source 进入 sink 之前吗？是否过滤后又拼接/解码/转换？
2. **防护对象**：校验的是最终使用的变量，还是中间变量/原始参数？
3. **防护语义**：防的是当前 sink 的上下文吗？SQL、HTML、JS、URL、路径、Shell 参数不能共用同一种转义。
4. **防护完整性**：白名单是否精确，正则是否锚定，覆盖大小写、编码、Unicode、分隔符、协议、重定向？
5. **二次处理**：校验后是否还有 URL/HTML decode、JSON/XML 解析、路径 normalize、模板渲染、DB 读出二次使用？
6. **框架/语言差异**：网关、中间件、路由、容器、反代对路径/编码/header 解析是否一致？类型系统是否被绕（PHP 弱类型、动态类型）？

固定结论之一：**有效防护 / 可绕过防护 / 防护不足待验证 / 无防护**。

---

## 11.2 黑名单与字符串替换
### 高风险写法
```
input.replace("../", "")      # 各语言等价
str_replace(";", "", $cmd)
strings.ReplaceAll(url, "127.0.0.1", "")
if "<script>" in input: ...
```
### 常见绕过
- 单次替换：`....//` → 替换后 `../`。
- 大小写：`<ScRiPt>`、`JaVaScRiPt:`。
- 编码：`%2e%2e%2f`、双编码 `%252e`、Unicode、HTML 实体、overlong UTF-8。
- 同义分隔符：Windows `\`、URL `//`、路径 `;/`、换行、制表符。
- Shell：过滤 `;` 但 `|`/`&&`/`||`/换行/`$()`/反引号仍可执行。
- URL：过滤 `127.0.0.1` 但十进制/八进制/十六进制 IP、IPv6、`localhost.`、DNS rebinding。

判定：黑名单/`replace` 只能作纵深防护。到达高危 sink 默认标"防护不足/可绕过"，除非还有严格白名单或上下文安全 API。

---

## 11.3 正则校验
### 检查点
- 是否用完整匹配/锚定 `^...$`，而非 `find`/`search`/部分匹配。
- 是否限制长度防 ReDoS。
- 是否明确字符集与大小写。
- 是否在 decode/normalize/parse 之后再校验最终值。
- 业务枚举（排序字段/表名/状态）应用枚举/映射而非自由正则。
### 常见绕过
- 未锚定：`abc<script>` 命中 `[a-z]+`。
- 后缀绕过：`shell.php.jpg`、`a.jpg/../shell.php`、`a.jpg%00.php`（老环境）。
- 域名绕过：`example.com.evil.com`、`evil.com@example.com`、`example.com@evil.com`。
- ReDoS：嵌套量词对长输入 CPU 消耗（Python `re`、.NET regex 尤其）。
> 各语言正则默认行为差异：PHP `preg_match` 非锚定；Python `re.match`(锚定开头非结尾)/`re.search`(任意位置)；Go `regexp.MatchString`(任意位置)；.NET `Regex.IsMatch`(任意位置)。**用错函数是高频绕过点。**

---

## 11.4 白名单是否真的有效
### 有效特征
- 固定枚举/Map/switch，用户输入不原样通过。
- URL 用精确 host allowlist + 解析后校验所有 A/AAAA。
- 文件名只允许 basename、无路径分隔符。
- 排序字段/表名服务端映射（`sort=name` → 列名 `user_name`）。
- 上传扩展名白名单 + 魔术字节/真实 MIME + Web 根外。
### 伪白名单
- `endsWith("example.com")`：可被 `badexample.com` 绕。
- `contains("trusted")`：只查子串。
- 白名单校验变量 A，sink 用变量 B。
- 校验原始 URL 但客户端跟随重定向到未校验地址。

---

## 11.5 编码、解码与规范化顺序
### 风险模式
- 先过滤后解码：`filter(raw)` → `decode(raw)` → sink。
- 校验路径字符串后再 `normalize()` 或文件系统自动解析。
- HTML escape 后拼入 JavaScript 字符串上下文。
- URL encode 仅编码 query，但用户控制完整 URL/host。
- JSON/XML 解析后产生新字段进入 sink。
```
grep -nE 'decode|encode|normalize|canonical|realpath|GetFullPath|filepath\.Clean|unquote|urldecode|html_entity_decode'
```
判定：安全顺序=解析/解码/规范化 → 校验最终语义值 → 使用安全 API。顺序反了通常可绕过。

---

## 11.6 各漏洞类型重点绕过面
| 类型 | 简单防护 | 绕过/判断重点 |
|------|----------|---------------|
| SQLi | 过滤 `'`/`--`/空格 | 数字型、注释变体、大小写、编码、二次注入；根本修复参数化/白名单 |
| 命令注入 | 过滤 `;` | `|`/`&&`/换行/`$()`/反引号/参数注入；根本修复不进 shell、参数数组+白名单 |
| 代码执行 | 过滤关键字 | 动态特性绕过（PHP 可变函数、Python `getattr`/内建绕过）；根本修复不 eval 用户输入 |
| XSS | 过滤 `<script>` | 事件属性、SVG、大小写、HTML 实体、JS/URL 上下文；根本修复上下文编码/CSP/模板自动转义 |
| 路径遍历 | 过滤 `../` | `..\`、双写、双编码、绝对路径、符号链接、ZipSlip；根本修复 normalize/canonical 后前缀校验 |
| 上传 | 黑名单后缀 | 双扩展、大小写、MIME 伪造、Web 根执行、解析差异；根本修复白名单+魔术字节+随机名+不可执行目录 |
| SSRF | 过滤 localhost/IP | IP 编码、IPv6、DNS rebinding、302、userinfo、Punycode；根本修复解析后 IP 校验+出网代理 |
| XXE | 过滤 `<!DOCTYPE` | 大小写/编码/间接 OOXML/SVG；根本修复解析器禁 DTD/外部实体 |
| 反序列化 | 黑名单类名/半开安全模式 | 见 11.9 与各 lang-*.md；根本修复白名单收敛具体类或改数据-only 格式 |
| 认证授权 | 前端隐藏按钮 | 直接请求接口；根本修复服务端鉴权/对象归属校验 |
| CSRF | 仅查 Referer | Origin 缺失、SameSite 差异、子域；根本修复 CSRF token+SameSite |
| 重定向 | `startsWith("/")` | `//evil.com`、`\evil`、编码、CRLF；根本修复相对路径规范化或精确白名单 |
| 内存越界 | 长度检查 | 有符号/无符号混用、整数溢出绕过长度检查、off-by-one；根本修复安全边界+安全容器（见 07） |

---

## 11.7 何时降级为误报
- 用上下文安全 API：预处理/参数化、ORM 参数、模板自动转义。
- 严格枚举/Map 映射，用户输入不直接进 sink。
- 路径经 `realpath`/`GetFullPath`/`filepath.Clean` 后校验在固定根且拒符号链接逃逸。
- URL 经标准解析 + 协议/host allowlist + 解析后 IP 校验，禁跳转或跳转重校验。
- XSS 输出位置由模板默认转义且未用不安全出口（`|safe`/`Html.Raw`/`text/template` 用于 HTML/`{!! !!}`）。
- 类型系统保证：Rust 借用检查防 UAF/数据竞争（但 `unsafe`/FFI 例外）；强类型转换后已非任意字符串。
即使降级也要写清"为什么防护有效"，不要只写"已有过滤"。

---

## 11.8 报告输出要求
每个存在防护的发现补充：
```
现有防护: <文件:行号> 用了哪些过滤/白名单/编码/鉴权/限流/类型保证。
绕过分析: 有效 / 可绕过 / 防护不足 / 待运行时验证。依据：上下文是否匹配、顺序是否正确、是否二次解析、可用哪些绕过类别。
结论影响: 防护有效则降置信度或排除；可绕过则保留漏洞并说明可利用前提。
```
未发现防护写"未发现有效防护"，不要空着。

---

## 11.9 反序列化防护绕过面（专项，跨语言）
反序列化是"加了防护仍最常被绕过"的类别。审计到**已有反序列化防护**时逐项判定，不要看到防护就降误报。各语言组件链细节见对应 `lang-*.md`。

### 判定流程
1. **防护类型**：白名单还是黑名单？黑名单默认按可绕过处理。
2. **覆盖范围**：全局生效还是只在部分入口/parser 实例？"半开"等于没开。
3. **是否仍可达危险类型**：动态类型（PHP `unserialize` 无 allowed_classes、Python 非 SafeLoader、.NET `TypeNameHandling` 未收敛）被显式打开抵消防护？
4. **类路径/可用链**：即使防护收窄，是否仍有可用 gadget/POP 链且白名单含宽基类？
5. **二次反序列化**：嵌套/签名对象包住被禁链绕过单层过滤。

### 各语言防护要点
- **PHP `unserialize`**：`unserialize($data, ['allowed_classes'=>false])` 或指定具体类白名单才安全；不设 = 全开可 POP 链；`phar://` 触发 `__wakeup/__destruct` 也要防。
- **Python `pickle`**：无安全模式，对不可信数据**根本不该 pickle**；`yaml.load` 必须 `SafeLoader`/`safe_load`；`jsonpickle`/`dill` 同样危险。
- **.NET**：`BinaryFormatter`/`NetDataContractSerializer`/`LosFormatter` 微软已标记危险，应弃用；`Json.NET` 的 `TypeNameHandling` 只能设 `None`，或用严格 `SerializationBinder` 收敛到具体类；`System.Text.Json` 默认不多态较安全。
- **Go**：`gob`/`json.Unmarshal` 到 `interface{}` + 反射调用要收敛允许类型；避免把反序列化结果直接作为可执行副作用。
- **Rust**：`serde` 到会触发副作用的类型时校验；`bincode`/`rmp` 对不可信数据限制大小与类型。

### 结论口径
- 白名单收敛到**具体业务类**、改用数据-only 格式（JSON/protobuf 且不多态）、或对不可信数据完全不反序列化 → 可判"有效防护"。
- 黑名单、半开安全模式、宽白名单、危险格式器未弃用 → 判"可绕过/防护不足"，在报告"绕过分析"写明可利用前提（需要哪个 gadget/POP 链、是否出网、运行时限制）。
