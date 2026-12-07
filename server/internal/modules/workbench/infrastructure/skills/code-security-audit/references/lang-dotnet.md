# 语言专项：.NET (C#)

.NET 特性漏洞重点：**不安全反序列化（BinaryFormatter/多态 JSON/ViewState）、反射与动态编译、XML/LDAP、Razor/表达式、P/Invoke 内存边界**。通用类别见 `01`–`11`。source：`Request.Query/Form/Body/Headers/Cookies`、`RouteData`、`Model` 绑定、消息/文件/gRPC。区分 **.NET Framework**（更多历史危险默认）与 **.NET Core/5+/8**（较安全默认）。

---

## N.1 不安全反序列化（最高频 RCE 面）
| 序列化器 | 风险 | 判定 |
|----------|------|------|
| `BinaryFormatter.Deserialize` | 任意类型 → gadget RCE（`ObjectDataProvider`/`TypeConfuseDelegate` 等，ysoserial.net） | 微软已标记危险/移除；对不可信数据用即高危 |
| `NetDataContractSerializer` / `SoapFormatter` / `LosFormatter` | 同 BinaryFormatter 类风险 | LosFormatter 用于 ViewState |
| `ObjectStateFormatter` / **ViewState** | `__VIEWSTATE` 若 MAC 关闭或 `machineKey` 泄露 → 反序列化 RCE | 查 `enableViewStateMac=false`、`ValidateRequest`、machineKey 硬编码 |
| `Json.NET (Newtonsoft)` `TypeNameHandling` | `All`/`Objects`/`Auto` + `$type` → 多态实例化 gadget RCE | 只能 `None`，或严格 `SerializationBinder` 白名单 |
| `System.Text.Json` | 默认不多态、较安全 | 除非自定义 converter 引入类型解析 |
| `fastJSON`/`FsPickler`/`MessagePack`(typeless) | 多态/类型嵌入风险 | 核对配置 |
| `XmlSerializer` | 类型受限相对安全；但 `Type` 用户可控则危险 | |
```
grep -nE 'BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter|TypeNameHandling|JavaScriptSerializer|SimpleTypeResolver|enableViewStateMac|machineKey'
```
判定：不可信数据进上述危险格式器 → 高危；`TypeNameHandling != None` 且 `$type` 可控 → 高危；ViewState MAC 关闭/密钥硬编码 → 高危。POP/gadget 与 ysoserial.net 链见验证。

## N.2 反射与动态编译（代码执行）
- `Assembly.Load`/`LoadFrom`/`LoadFile` + 用户控制路径/字节 → 加载恶意程序集。
- `Activator.CreateInstance(Type.GetType(userInput))`、`MethodInfo.Invoke` 用户控制类型/方法名。
- `CSharpCodeProvider`/`CodeDomProvider`/Roslyn `CSharpScript.EvaluateAsync(userInput)` → 编译执行。
- `Process.Start`/`ProcessStartInfo`（见 01 命令执行）。
```
grep -nE 'Assembly\.Load|Type\.GetType|Activator\.CreateInstance|MethodInfo|\.Invoke\(|CSharpScript|CodeDomProvider|CSharpCodeProvider|Process\.Start|ProcessStartInfo'
```

## N.3 SQL / ORM（见 01）
- `SqlCommand("..."+x)`、字符串插值 `$"...{x}"` → 注入。
- 参数化 `SqlParameter`/`AddWithValue`；EF Core `FromSqlRaw`(危险，用 `FromSqlInterpolated` 或参数)、LINQ 安全。
```
grep -nE 'SqlCommand|OleDbCommand|FromSqlRaw|ExecuteSqlRaw|AddWithValue|\$"[^"]*SELECT'
```

## N.4 XML / XXE / XPath / LDAP（见 01/04）
- `XmlDocument`/`XmlTextReader`：.NET Framework 旧版默认处理外部实体；设 `XmlResolver=null`、`DtdProcessing=Prohibit`。.NET Core 默认较安全。
- `DirectorySearcher`/`DirectoryEntry` LDAP filter 拼接 → LDAP 注入。
```
grep -nE 'XmlDocument|XmlTextReader|XmlReaderSettings|DtdProcessing|XmlResolver|XPathNavigator|DirectorySearcher|DirectoryEntry'
```

## N.5 XSS / 模板（见 04）
- Razor `@x` 默认 HTML 编码（安全）；`@Html.Raw(x)`/`HtmlString`/`MvcHtmlString` 不编码（危险）。
- `Response.Write`/`<%= %>`(WebForms) 不编码。
- Request Validation（`ValidateRequest`）在 Core 已移除，别依赖它。
- RazorEngine/DotLiquid/Scriban 用户模板 → SSTI（见 01 §1.4）。
```
grep -nE 'Html\.Raw|HtmlString|MvcHtmlString|Response\.Write|<%=|RazorEngine|Scriban|DotLiquid'
```

## N.6 Mass Assignment / 过度绑定（见 09）
- `TryUpdateModel`/`UpdateModel`、`[Bind]` 未限定、`_mapper.Map(dto, entity)`、直接 `[FromBody] Entity` → 客户端可写敏感字段（`IsAdmin`/`Role`）。
```
grep -nE 'TryUpdateModel|UpdateModel\(|\[Bind|BindProperty|_mapper\.Map|FromBody\]\s*\w*(Entity|Model|User|Account)'
```

## N.7 认证 / 授权 / JWT（见 02）
- `[Authorize]` 缺失/`[AllowAnonymous]` 误用；策略/角色未覆盖。
- ASP.NET Identity、JWT `TokenValidationParameters`：`ValidateIssuer/Audience/Lifetime/IssuerSigningKey` 是否全开；`ValidateIssuerSigningKey=false` 或接受 `none` 危险。
- Antiforgery（CSRF）：`[ValidateAntiForgeryToken]` 是否用于状态变更 + Cookie 鉴权（见 05）。
```
grep -nE '\[Authorize|AllowAnonymous|TokenValidationParameters|ValidateIssuer|ValidateLifetime|ValidateIssuerSigningKey|ValidateAntiForgeryToken'
```

## N.8 配置 / 调试面（见 10）
- `web.config`/`appsettings*.json`：连接串明文、`customErrors=Off`、`debug=true`、machineKey 硬编码、`UseDeveloperExceptionPage` 生产、Swagger 生产开、trace.axd/ELMAH 暴露、CORS `AllowAnyOrigin`+credentials。
```
grep -nE 'customErrors|debug\s*=\s*"true"|machineKey|UseDeveloperExceptionPage|connectionString|AllowAnyOrigin|EnableSensitiveDataLogging'
```

## N.9 P/Invoke / unsafe / 内存边界（见 07）
- `[DllImport]`、`unsafe`/`fixed`/`stackalloc`、`Marshal.Copy`/`Marshal.PtrToStructure` 长度错误 → 越界。
- 托管本身内存安全，问题在 native 边界与 `unsafe` 块。
```
grep -nE 'DllImport|\bunsafe\b|stackalloc|Marshal\.(Copy|PtrToStructure|AllocHGlobal)|fixed\s*\('
```

## N.10 依赖（见 06）
`dotnet list package --vulnerable`；重点 Newtonsoft.Json、log4net(XXE)、旧 System.* 反序列化组件。

---

## .NET 审计输出要点
反序列化写清格式器/类型解析配置与可达 gadget（ysoserial.net 链），ViewState 注明 MAC/machineKey 状态。反射/动态编译写清用户可控的类型/方法/程序集来源。区分 .NET Framework 与 Core 的默认安全差异。Mass Assignment 列出可越权写入的敏感字段。
