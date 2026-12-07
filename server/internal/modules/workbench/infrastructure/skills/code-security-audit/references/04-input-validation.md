# 第四类：输入验证与输出编码（跨语言）

涵盖 XSS、路径遍历/任意文件读写、任意文件上传、反序列化（概览，细节见各 `lang-*.md`）、SSRF、XXE、CRLF/Header 注入。

---

## 4.1 XSS（跨站脚本）

### Source
请求参数/头/Cookie/上传文件名/数据库取出的历史数据（存储型）。

### Sink（按语言/模板）
| 类型 | 危险点 |
|------|--------|
| 反射型 | 参数原样写回响应：PHP `echo $_GET`、Python `HttpResponse(user)`/Flask 直接返回、Go `w.Write([]byte(user))`、.NET `Response.Write`/`@Html.Raw` |
| 模板不转义 | Jinja2 `{{x|safe}}`/`autoescape off`、Go `text/template`(不转义) vs `html/template`(转义)、Razor `@Html.Raw`、Blade `{!! !!}`、Twig `|raw` |
| 存储型 | 数据入库后渲染（评论/昵称/富文本） |
| DOM 型 | 后端把数据塞进 `<script>` 内联 JSON / 前端 `innerHTML` |

### 审计要点
- **模板默认转义是关键判定**：
  - Go `html/template` 自动按上下文转义（安全）；`text/template` 不转义（危险，用于 HTML 即漏洞）。
  - Django/Jinja2 默认自动转义；`|safe`/`mark_safe`/`autoescape off` 关闭即危险。
  - Razor 默认 HTML 编码；`@Html.Raw`/`HtmlString` 不编码。
  - PHP 无默认转义，靠 `htmlspecialchars`/`htmlentities`；Twig `{{}}` 默认转义、`|raw` 关闭；Blade `{{}}` 转义、`{!! !!}` 不转义。
- JSON API 返回 `application/json` 一般不触发 XSS；但 JSONP（callback 拼接）或返回 `text/html` 危险。
- 富文本走白名单 sanitizer（DOMPurify/bleach/HtmlSanitizer/bluemonday(Go)）。
```
grep -nE 'echo |print |Response\.Write|Html\.Raw|\|safe|mark_safe|autoescape|text/template|\{!!|\|raw|innerHTML|dangerouslySetInnerHTML|render_template_string'
```
误报排除：已上下文编码；框架自动转义模板未用不安全出口；纯 JSON + 前端框架默认转义（但 `v-html`/`dangerouslySetInnerHTML` 又引回）。

修复：按上下文输出编码；富文本白名单 sanitizer；`Content-Type` 明确 + `X-Content-Type-Options: nosniff` + CSP。

---

## 4.2 路径遍历 / 任意文件读写

### Source
文件名/路径参数、上传文件名、ZIP 条目名（ZipSlip）。

### Sink（按语言）
| 语言 | 危险 sink |
|------|-----------|
| PHP | `fopen`/`file_get_contents`/`readfile`/`include`/`require`(见 LFI)/`unlink`/`file_put_contents` 拼用户路径 |
| Python | `open(user)`/`os.path.join(base,user)`(user 绝对路径逃逸)/`send_file`/`shutil` |
| Go | `os.Open`/`ioutil.ReadFile`/`http.ServeFile`/`filepath.Join`(不防 `..` 需 `filepath.Clean`+前缀校验) |
| .NET | `File.ReadAllText`/`Path.Combine`(绝对路径逃逸)/`FileStream` |
| C/C++ | `fopen`/`open`/`read`/CreateFile 拼用户路径 |
| Rust | `fs::read`/`File::open`/`Path::join`(绝对路径逃逸) |

### 审计要点
- 找 `../`、`..\`、`%2e%2e` 是否被过滤；注意**二次解码**与**绝对路径**绕过（`/etc/passwd`、`C:\`）。
- 正确做法：规范化后前缀校验——`realpath`/`filepath.Clean`/`Path.GetFullPath` 后 `startsWith(baseDir)`；仅 `replace("../","")` 可被 `....//` 绕过。
- `Path.Combine`/`filepath.Join`/`os.path.join`：**若某段是绝对路径会丢弃前面的 base**，是高频陷阱。
- ZipSlip：解压前校验 entry 规范化路径在目标目录内（各语言解压库均有此坑）。
```
grep -nE 'fopen|file_get_contents|readfile|open\(|ReadFile|ServeFile|ReadAllText|Path\.Combine|filepath\.Join|os\.path\.join|fs::read|File::open|include|require'
```
误报排除：路径经规范化 + 前缀校验；文件名白名单 `^[\w.-]+$` 无分隔符；固定目录 + 服务端生成名（UUID）。

---

## 4.3 任意文件上传

### 危险模式
- 保存路径用原始文件名。
- 仅校验前端/`Content-Type`（可伪造）而非真实类型。
- 上传目录在 Web 可访问路径下且可解析脚本（PHP `.php`/`.phtml`、ASP `.aspx`、JSP）；Nginx/Apache 解析漏洞、`.htaccess`。
- 黑名单校验（大小写、`.phtml`、双扩展、空字节、`::$DATA` 绕过）。

### 审计要点
- 白名单扩展名 + 真实 MIME（魔术字节）双重校验。
- 存储目录在 Web 根外、禁用执行。
- 重命名随机名 + 固定安全扩展。
- 图片二次渲染（防图片马/phar，见 lang-php 与 07）。
```
grep -nE 'move_uploaded_file|\$_FILES|MultipartFile|FormFile|SaveAs|multipart|filename|getOriginalFilename|upload'
grep -nE '\.(php|phtml|php5|asp|aspx|jsp|jspx)'
```

---

## 4.4 反序列化（概览）

> 各语言细节见对应 `lang-*.md`（PHP POP 链/`phar://`、Python pickle/yaml、.NET BinaryFormatter、Go gob/第三方、Rust serde 误用）。

### 快速 Sink 速查
| 语言 | 危险点 |
|------|--------|
| PHP | `unserialize($user)`、`phar://` 触发、`__wakeup`/`__destruct` POP 链、`yaml_parse` |
| Python | `pickle.loads`/`cPickle`、`yaml.load`(无 SafeLoader)、`marshal`、`shelve`、`jsonpickle`、`dill` |
| .NET | `BinaryFormatter.Deserialize`、`NetDataContractSerializer`、`LosFormatter`(ViewState)、`Json.NET TypeNameHandling.All`、`fastJSON`、`ObjectStateFormatter` |
| Go | `encoding/gob`(可控类型)、第三方不安全反序列化、`json.Unmarshal` 到 `interface{}` + 反射调用 |
| Rust | `serde` + 不可信数据到可执行副作用类型、`bincode`/`rmp` 误用（相对少见，重点在逻辑） |
| C/C++ | 自定义二进制解析（多为内存安全问题，见 07） |

任意出现以上且数据用户可控 → 进对应 `lang-*.md` 深挖利用链/POP 链/gadget。

---

## 4.5 SSRF（服务端请求伪造）

### Source
URL/host/ip/地址参数：图片抓取、URL 预览、Webhook、文件下载代理、PDF 渲染、远程引用、回调地址、对象存储导入。

### Sink（按语言 HTTP 客户端）
| 语言 | Sink |
|------|------|
| PHP | `curl_exec`/`file_get_contents(url)`/`fopen(url)`/`fsockopen`/`GuzzleHttp` |
| Python | `requests.get`/`urllib.request.urlopen`/`urllib3`/`httpx`/`aiohttp`/`socket` |
| Go | `http.Get`/`http.Client.Do`/`net.Dial`/`url.Parse`+请求 |
| .NET | `HttpClient`/`WebClient`/`WebRequest.Create`/`HttpWebRequest` |
| C/C++ | libcurl/自建 socket 连接用户 host |
| Rust | `reqwest`/`hyper`/`ureq`/`TcpStream::connect` |

### 审计要点
- 是否允许用户控制完整 URL/host。
- 是否校验协议（仅 http/https，禁 `file://`/`gopher://`/`dict://`/`ftp://`）。
- 是否过滤内网/保留地址：`127.0.0.1`、`::1`、`0.0.0.0`、`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、`localhost`。
- IP 绕过：十进制/八进制/十六进制 IP、IPv6 mapped、短写、`localhost.`、尾随点、Punycode、userinfo `user@host`、URL 二次解码。
- **DNS rebinding / 302 跳转**：是否跟随重定向，跳转后是否重新解析校验最终 IP。
- 云 metadata：AWS `169.254.169.254`、GCP `metadata.google.internal`、Azure `169.254.169.254/metadata`、阿里云 `100.100.100.200`、腾讯云 `metadata.tencentyun.com`；能访问即高风险，验证不读真实凭证。
- 非 HTTP SSRF：用户控制 host/port 进 socket → 内网端口探测。
```
grep -nE 'curl_exec|file_get_contents|fsockopen|requests\.(get|post)|urlopen|http\.(Get|Post)|HttpClient|WebRequest|WebClient|reqwest|TcpStream|net\.Dial|GuzzleHttp'
```
误报排除：URL 为固定常量/配置，用户仅控路径段且已编码；已用协议白名单 + 精确域名白名单 + 解析后 IP 校验 + 禁跳转/跳转重校验。

修复：协议白名单 + 精确域名白名单（不用 `endsWith`）；解析 host + 所有 A/AAAA 记录校验非内网；连接前用校验后地址防 rebinding；禁跳转或跳转重校验；禁云 metadata；出网走统一代理 allowlist。

---

## 4.6 XXE（XML 外部实体注入）

### Source
上传 XML、SOAP、SAML、`application/xml` 请求体、SVG、DOCX/XLSX(OOXML)、RSS。

### Sink（未禁用外部实体的解析器，按语言）
| 语言 | 解析器/危险默认 |
|------|-----------------|
| PHP | `simplexml_load_*`/`DOMDocument->load*`（需 `libxml_disable_entity_loader`(旧)或不设 `LIBXML_NOENT`）、`XMLReader` |
| Python | `lxml.etree`(默认解析实体，需 `resolve_entities=False`)、`xml.etree`(较安全但 billion laughs)、`xml.sax`/`xml.dom.minidom`、`xmlrpc` — 推荐 `defusedxml` |
| .NET | `XmlDocument`(旧版默认 `XmlResolver` 处理外部实体)、`XmlTextReader`、`XDocument`、`XmlReader`(需 `DtdProcessing.Prohibit`) |
| Go | `encoding/xml`（默认不解析外部实体，相对安全，但 DTD/entity 需注意） |
| C/C++ | libxml2（需 `XML_PARSE_NOENT` 关、避免 `XML_PARSE_DTDLOAD`）、Xerces |
| Rust | `quick-xml`/`serde-xml`（多数默认不解析外部实体） |

### 审计要点
- 找 XML 解析创建点，检查是否禁用 DTD/外部实体。
- 安全配置：.NET `DtdProcessing = Prohibit` / `XmlResolver = null`；libxml 不启用 `NOENT`；Python 用 `defusedxml`；PHP 现代版本默认较安全但确认未显式开 `LIBXML_NOENT`。
- 无回显关注 Blind XXE(OOB)、错误带外、SSRF/文件读取/DoS(Billion Laughs)。
```
grep -nE 'simplexml_load|DOMDocument|libxml|XmlDocument|XmlTextReader|XmlReader|DtdProcessing|lxml|etree|xml\.sax|minidom|LIBXML_NOENT|XML_PARSE'
```
误报排除：已禁 DTD/外部实体；XML 完全服务端生成用户不可控。

---

## 4.7 CRLF 注入 / HTTP 响应拆分 / Header 注入

用户可控数据未过滤 `\r`/`\n` 就进入响应头/重定向 Location/Cookie/日志。多数现代运行时对 `setHeader` 拦 CRLF，但**自研响应拼接、重定向、下载头、网关回写、日志写入**仍常见。

### Sink
| 场景 | 危险写法 |
|------|----------|
| 响应头 | `header("...".$user)`(PHP)、`w.Header().Set`、`Response.Headers.Add`、`response['X']=user` |
| 重定向 | `header("Location: ".$user)`、`redirect(user)`、`Response.Redirect` |
| 下载头 | `Content-Disposition: attachment; filename=` 拼用户名 |
| Cookie | 手工拼 `Set-Cookie` |
| 邮件头 | 邮件 subject/收件人拼接（SMTP header 注入） |
```
grep -nE 'header\(|setHeader|Header\(\)\.Set|Headers\.Add|Location:|Redirect|Set-Cookie|Content-Disposition|mail\(|Subject'
```
误报排除：现代运行时对 header 中 CRLF 抛异常/剥离；值为强类型/白名单。文件下载 `filename` 用户可控是高频点，除 CRLF 外看是否反射进响应造成下载 XSS。

验证（无损）：注入 `%0d%0aX-Injected:%20test` 看响应是否出现该头；重定向注入 `%0d%0aSet-Cookie` 看是否写入。

---

## 通用输出
每条记录：source 位置 → 数据流 → sink 位置（含**语言**）→ 现有防护(编码/校验/白名单/框架默认) → 框架默认行为 → 可达性 → 置信度。验证方法见 `08-verification.md`。反序列化深入见各 `lang-*.md`。
