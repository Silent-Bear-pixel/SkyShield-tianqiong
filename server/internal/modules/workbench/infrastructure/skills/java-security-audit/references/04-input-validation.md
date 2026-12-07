# 第四类：输入验证与输出编码

涵盖 XSS、路径遍历/任意文件读取、任意文件上传、反序列化（概览，详见 `07-deserialization.md`）、SSRF、XXE、CRLF/Header 注入。

---

## 4.1 XSS（跨站脚本）

### Source（用户可控）
`@RequestParam` / `@PathVariable` / `@RequestBody` / `request.getParameter` / `request.getHeader` / Cookie / 数据库取出的历史数据（存储型）。

### Sink

| 类型 | Sink | 说明 |
|------|------|------|
| 反射型 | 参数原样写回响应 | `response.getWriter().print(userInput)`、`@ResponseBody` 返回 HTML 字符串 |
| 反射型 | JSP `<%= %>`、EL `${param.x}` 未转义 | JSP 表达式直出 |
| 存储型 | 数据入库后渲染到页面 | 评论/昵称/富文本 |
| DOM型 | 后端把数据塞进 `<script>` 内联 JSON / `innerHTML` | 前端 JS 处理 |

### 审计要点
- **模板引擎默认转义**是关键判定：
  - Thymeleaf `th:text` **自动转义**（安全）；`th:utext` **不转义**（危险）。
  - FreeMarker 默认不转义，除非配置 `?html` 或 `auto_esc`。
  - JSP `<c:out>` 转义；`<%= %>` 与 `${}`（EL）**不转义**。
  - Velocity 默认不转义。
- `@RestController` 返回 `Content-Type: application/json` 时，纯 JSON 一般不触发 XSS；但若返回 `text/html` 或 JSONP（callback 参数拼接）则危险。
- 关注富文本/Markdown 渲染：是否用 OWASP Java HTML Sanitizer / jsoup `clean()` 做白名单过滤。

### 正则（Grep）
```
getWriter\(\)\.(print|write|append)\(.*get(Parameter|Header)
th:utext
<%=.*request\.|<%=.*param
@ResponseBody[\s\S]{0,200}return.*\+.*(param|request)
\.callback|jsonp
```

### 误报排除
- 已用 `HtmlUtils.htmlEscape` / `StringEscapeUtils.escapeHtml4` / `ESAPI.encoder()` 编码。
- 框架自动转义模板（Thymeleaf `th:text`）。
- 纯 JSON API 且前端框架（React/Vue）默认转义（但 `v-html`/`dangerouslySetInnerHTML` 又会引回）。

### 修复
- 输出编码（按上下文：HTML body / 属性 / JS / URL）。
- 富文本走白名单 sanitizer。
- 响应头 `Content-Type` 明确 + `X-Content-Type-Options: nosniff` + CSP。

---

## 4.2 路径遍历 / 任意文件读取写入

### Source
文件名、路径参数：`@RequestParam String fileName`、`@PathVariable`、上传文件 `getOriginalFilename()`、ZIP 条目名（ZipSlip）。

### Sink

| Sink | 风险 |
|------|------|
| `new File(base, userInput)` / `new File(userInput)` | 路径遍历读写 |
| `new FileInputStream(userInput)` / `Files.readAllBytes(Paths.get(userInput))` | 任意文件读 |
| `new FileOutputStream(userInput)` / `Files.write(...)` | 任意文件写 |
| `ResourceUtils.getFile` / `ClassPathResource(userInput)` | 资源读取 |
| `response` 写文件流（下载接口） | 下载任意文件 |
| ZIP 解压 `new File(destDir, entry.getName())` | ZipSlip 目录穿越写 |

### 审计要点
- 找 `../`、`..\`、`%2e%2e` 是否被过滤；注意 **二次解码** 与 **绝对路径** 绕过（`/etc/passwd`、`C:\`）。
- `getCanonicalPath().startsWith(baseDir)` 是正确做法；仅 `replace("../","")` 可被 `....//` 绕过。
- 静态资源映射 `addResourceHandlers` 配置不当也可穿越。

### 正则
```
new File\(.*(param|request|fileName|path|name)
Files\.(read|write|newInputStream|newOutputStream)\(.*Paths\.get\(.*(param|request|name)
new FileInputStream\(.*(param|request|name)
getOriginalFilename\(\)
new File\(.*getName\(\)        // ZipSlip
```

### 误报排除
- 路径经 `getCanonicalPath()` 校验且 `startsWith(白名单根目录)`。
- 文件名经白名单/正则 `^[\w.-]+$` 限制且不含分隔符。
- 仅在固定目录、文件名由服务端生成（UUID）。

### 修复
- 规范化后校验前缀：`Paths.get(base).resolve(name).normalize().startsWith(base)`。
- 文件名白名单，去除路径分隔符；下载用 ID 映射真实文件。
- ZipSlip：解压前校验 `entry` 规范化路径在目标目录内。

---

## 4.3 任意文件上传

### Source
`MultipartFile file`、`getOriginalFilename()`、`Content-Type`、文件内容。

### Sink / 危险模式
- 保存路径用原始文件名：`file.transferTo(new File(dir, file.getOriginalFilename()))`。
- 仅校验前端/`Content-Type`（可伪造）而非真实类型。
- 上传目录在 Web 可访问路径下且可解析脚本（`.jsp`/`.jspx`/`war`），或 Nginx/Apache 解析漏洞、`.htaccess`。
- 黑名单校验（可被大小写、`.jspx`、`::$DATA`、双扩展名、空字节绕过）。

### 审计要点
- 是否白名单扩展名 + 真实 MIME（`Tika`/魔术字节）双重校验。
- 存储目录是否在 Web 根外、是否禁用执行。
- 重命名为随机名 + 固定安全扩展名。
- 图片是否二次渲染（防 phar/图片马，结合反序列化 `07`）。

### 正则
```
MultipartFile
transferTo\(
getOriginalFilename\(\)
getContentType\(\)
\.(jsp|jspx|war|phar)
```

### 修复
- 扩展名白名单 + 内容类型校验（魔术字节）+ 随机文件名。
- 存储在 Web 根之外，禁止上传目录脚本执行。
- 限制大小、做病毒/内容扫描。

---

## 4.4 反序列化（概览）

> 详见 `references/07-deserialization.md`（专项：组件识别、gadget chain 追踪）。

### 快速 Sink 速查
| 组件 | 危险点 |
|------|--------|
| 原生 | `ObjectInputStream.readObject()` / `readUnshared()` |
| Fastjson | `JSON.parse` / `JSON.parseObject`（开启 autoType 或 ≤1.2.68 绕过） |
| Jackson | `enableDefaultTyping()` / `@JsonTypeInfo` 多态 + 危险类在类路径 |
| XStream | `xstream.fromXML(userInput)`（默认不安全，需 `addPermission`） |
| SnakeYAML | `new Yaml().load(userInput)`（无 SafeConstructor） |
| Hessian/Burlap | `HessianInput.readObject` |
| Kryo / 其他 | 自定义反序列化 |

任意出现以上且数据来自用户 → 进入 `07` 深挖利用链。

---

## 4.5 SSRF（服务端请求伪造）

### Source
URL / host / ip / 地址参数：图片抓取、URL 预览、Webhook、文件下载代理、PDF 渲染、XML/SVG 远程引用、回调地址、开放平台配置、对象存储导入、`@RequestParam String url`。

### Sink

| 库 | Sink |
|----|------|
| JDK | `new URL(u).openConnection()/openStream()`、`HttpURLConnection`、Java 11 `HttpClient.send(HttpRequest)` |
| Socket | `new Socket(host, port)`、`SocketChannel.open(...)`、Netty `Bootstrap.connect(host, port)` |
| Apache HttpClient | `httpClient.execute(new HttpGet(u))`、`HttpClientBuilder` |
| OkHttp | `new Request.Builder().url(u)` |
| Spring | `RestTemplate.getForObject(u, ...)`、`RestTemplate.exchange(...)`、`WebClient.get().uri(u)` |
| Feign / Jersey / 其他客户端 | `@FeignClient(url=...)`、Jersey `Client.target(u)`、Unirest、AsyncHttpClient、Reactor Netty `HttpClient` |
| 解析/渲染间接请求 | `ImageIO.read(new URL(u))`、`Jsoup.connect(u)`、PDF/HTML 渲染器、Markdown/富文本远程资源加载 |
| 命令代理 | `Runtime`/`ProcessBuilder` 调 `curl`/`wget`/`ffmpeg`/`wkhtmltopdf` 等 |

### 审计要点
- 是否允许用户控制完整 URL / host。
- 是否校验协议（应仅 http/https，禁 `file://`、`gopher://`、`dict://`、`ftp://`）。
- 是否过滤内网地址与保留地址：`127.0.0.1`、`::1`、`0.0.0.0`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、IPv6 link-local/unique-local、`localhost`。
- 是否处理 IP 绕过：十进制/八进制/十六进制 IP、IPv6 mapped IPv4、短写 IP、`localhost.`、大小写、尾随点、Punycode、userinfo `user@host`、`@`、反斜杠、URL 二次解码。
- **DNS rebinding / 302 跳转** 绕过：是否跟随重定向，是否在每次跳转后重新解析并校验最终 IP。
- 云环境重点：AWS/Azure/GCP/阿里云/腾讯云/华为云元数据地址与 metadata header；只要能访问元数据服务即高风险，验证时不读取真实凭证。
- 非 HTTP SSRF：用户控制 host/port 进入 Socket/Netty 可造成内网端口探测或协议探测，也按 SSRF 处理。

### 云 metadata 重点

| 云厂商/环境 | 常见地址 / 特征 | 审计重点 |
|-------------|-----------------|----------|
| AWS EC2 | `169.254.169.254`、IPv6 `fd00:ec2::254`、IMDSv2 `X-aws-ec2-metadata-token` | 是否可达 metadata；是否强制 IMDSv2；验证不读取凭证 |
| GCP | `metadata.google.internal`、`169.254.169.254`、Header `Metadata-Flavor: Google` | 是否允许访问 metadata host；是否阻断 link-local |
| Azure | `169.254.169.254/metadata/instance`、Header `Metadata: true` | 是否阻断 metadata endpoint |
| 阿里云 | `100.100.100.200` | 是否阻断实例元数据服务 |
| 腾讯云 | `metadata.tencentyun.com`、`169.254.0.23` | 是否阻断 metadata host/IP |
| 华为云 | `169.254.169.254` | 是否阻断 link-local metadata |

云元数据验证只证明"可达/不可达"即可；不得读取、展示或外传真实 AK/SK、临时凭证、实例身份文档。

### 正则
```
new URL\(.*(param|request|url|uri|host)
HttpRequest\.newBuilder\(.*(URI|uri|url)|HttpClient\.newHttpClient|\.send\(
RestTemplate.*(getForObject|getForEntity|exchange)\(.*(param|url)
WebClient.*\.uri\(.*(param|url)
HttpGet\(.*(param|url)|HttpPost\(.*(param|url)
@FeignClient\(.*url|Feign\.builder|Client\.target\(|Unirest\.(get|post)|AsyncHttpClient|ReactorClientHttpConnector
new Socket\(.*(host|ip|param|request)|SocketChannel\.open|Bootstrap\.connect\(
ImageIO\.read\(.*new URL
Jsoup\.connect\(.*(param|url)
curl|wget|ffmpeg|wkhtmltopdf
```

### 误报排除
- URL 为固定常量/配置，用户仅控路径段且已编码。
- 已用协议白名单 + 精确域名白名单 + 解析后 IP 校验 + 禁跳转或跳转后重复校验。
- 仅允许访问内部固定服务名，用户不可控制 host/port，且路径/query 已按上下文编码。

### 修复
- 协议白名单（http/https）+ 精确域名白名单；不要用后缀 `endsWith` 粗略匹配。
- URL 规范化后解析 host，DNS 解析得到所有 A/AAAA 记录，校验非内网/非保留段；连接前使用校验后的地址，防 DNS rebinding。
- 禁止跟随重定向；如业务必须跟随，重定向后的每个 URL 都重新执行协议、域名和 IP 校验。
- 禁止访问云元数据与保留地址；在云环境通过网络策略/安全组/代理层阻断 metadata。
- 出网走统一代理，代理层做域名/IP allowlist、审计日志、超时与响应大小限制。
- 非 HTTP 连接禁止用户控制 host/port；必须开放时仅允许固定白名单目标。

### 输出要求
SSRF 发现需写清：
- Source：哪个参数/字段控制 URL、host、ip、port 或回调地址。
- Sink：具体客户端/API 与 `文件:行号`。
- 防护状态：协议白名单、域名白名单、解析后 IP 校验、跳转策略、代理策略。
- 绕过面：是否存在重定向、DNS rebinding、IP 编码、userinfo、IPv6、metadata 或非 HTTP 连接风险。
- 验证证据：受控回连记录、DNSLog/HTTP 访问日志、响应时间或状态码差异；云 metadata 只记录可达性，不展示真实凭证。

---

## 4.6 XXE（XML 外部实体注入）

### Source
任何用户可控 XML：上传的 XML、SOAP、SAML、`Content-Type: application/xml` 的请求体、SVG、DOCX/XLSX(OOXML)、RSS。

### Sink（未禁用外部实体的解析器）

| API | 危险默认 |
|-----|----------|
| `DocumentBuilderFactory` / `DocumentBuilder` | 默认处理外部实体 |
| `SAXParserFactory` / `SAXParser` | 默认处理 |
| `XMLInputFactory` (StAX) | 默认处理 |
| `XMLReader` (`SAXReader`, dom4j) | 默认处理 |
| `TransformerFactory` / `Transformer` | 可加载外部 DTD/XSLT |
| `Unmarshaller` (JAXB)、`SchemaFactory`、`Validator` | 视配置 |
| `XPathExpression` 配合 XML 解析 | 间接 |
| `SAXBuilder` (JDOM) | 默认处理 |

### 审计要点
- 找 XML 解析工厂，检查是否设置了**禁用外部实体**的安全特性。
- 安全配置范例（任一足以防护）：
  ```java
  dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  // 或
  dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
  dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
  dbf.setExpandEntityReferences(false);
  dbf.setXIncludeAware(false);
  ```
  StAX：`xif.setProperty(XMLInputFactory.SUPPORT_DTD, false)`。
  Transformer：`tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, ""); ...ACCESS_EXTERNAL_STYLESHEET`。
- 无回显时关注 **Blind XXE（OOB）** 与 **错误带外**、**SSRF/文件读取/DoS(Billion Laughs)**。

### 正则
```
DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|SAXReader|SAXBuilder|TransformerFactory|XMLReader
newDocumentBuilder|newSAXParser|createXMLStreamReader
setFeature|setProperty|disallow-doctype-decl|external-general-entities
```
策略：**找到解析器创建点 → 反查是否在同一处禁用 DTD/外部实体**；未禁用即高风险。

### 误报排除
- 已显式 `disallow-doctype-decl=true` 或关闭外部实体。
- XML 完全由服务端生成，用户不可控输入内容。

### 修复
- 禁用 DTD（`disallow-doctype-decl=true`）为首选；否则关闭外部一般/参数实体与外部 DTD/样式表。
- 升级解析库；OOXML/SVG 等间接 XML 入口同样处理。

---

## 4.7 CRLF 注入 / HTTP 响应拆分 / Header 注入

用户可控数据**未过滤 `\r`/`\n` 就进入 HTTP 响应头/重定向 Location/Cookie/日志**，可注入额外响应头、拆分响应（响应拆分→缓存投毒/XSS）、伪造 Set-Cookie，或污染日志。Servlet 容器多数已对 `setHeader` 拦 CRLF，但**自研响应拼接、重定向、文件下载头、Nginx/网关回写**仍常见。

### Sink
| 场景 | 危险写法 |
|------|----------|
| 响应头 | `response.setHeader(name, userInput)`、`addHeader`、`response.setContentType(userInput)` |
| 重定向 | `response.sendRedirect(userInput)`、`Location` 头拼接（与 `05` 不安全重定向同源，但此处关注 CRLF） |
| 下载头 | `Content-Disposition: attachment; filename=` 拼接用户文件名（含 `\r\n` 可注入头/二次 XSS） |
| Cookie | `new Cookie(name, userInput)`、`Set-Cookie` 手工拼接 |
| 邮件头 | `MimeMessage.setSubject/addRecipient`（SMTP Header 注入，`\r\n` 注入额外收件人/附件） |

### 审计动作
```
grep -nE 'setHeader|addHeader|setContentType|sendRedirect|addCookie|new Cookie|Content-Disposition|setSubject|addRecipient|MimeMessage'
```
对每处看：写入响应头/重定向/Cookie/邮件头的值是否含用户输入，且是否过滤了 `\r`、`\n`、`%0d`、`%0a`、`%0d%0a`（及双重编码 `%250d`）。

### 误报排除 / 判定
- 现代 Tomcat/Jetty/Undertow 对 `setHeader` 中的 CRLF 默认抛异常/剥离 → RCE/拆分面缓解，但**手工拼接 socket 输出、网关层回写、日志写入**不受此保护。
- 值为强类型/白名单（枚举、固定 URL、`Long`）→ 不可控。
- 文件下载 `filename` 用户可控是高频点：除 CRLF 外还要看是否反射进响应造成下载 XSS。

### 验证（无损）
- 注入 `%0d%0aX-Injected:%20test`，看响应里是否出现 `X-Injected` 头。
- 重定向处注入 `%0d%0aSet-Cookie:%20x=1`，看是否被写入 Set-Cookie。
- 邮件头处提交含 `\r\nBcc: attacker@x` 的输入（仅在授权测试账号），看是否多发。

### 修复
- 移除/拒绝输入中的 `\r`/`\n`（解码后再校验）；用框架的 `ResponseEntity`/`HttpHeaders` 而非手工拼接；重定向用白名单；下载文件名做 `URLEncoder` 编码或限定为 basename + 白名单字符集。

---

## 通用输出
每条记录：source 位置 → 数据流 → sink 位置 → 现有防护(编码/校验/白名单) → 框架默认行为 → 可达性 → 置信度。验证方法见 `08-verification.md`。
