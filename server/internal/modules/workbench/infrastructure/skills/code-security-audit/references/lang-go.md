# 语言专项：Go

Go 特性漏洞重点：**命令执行、`text/template` vs `html/template`、路径清洗、SSRF、并发竞态、`unsafe`/`cgo`、错误处理与 panic**。Go 内存安全较好（GC + 边界检查），但 `unsafe`/`cgo`/数据竞争仍可致内存问题。通用类别见 `01`–`11`。source：`r.URL.Query()`/`r.FormValue`/`r.Header`/`r.Body`/`r.Cookie`/`os.Args`/`os.Getenv`。

---

## G.1 命令执行（见 01）
- `exec.Command(name, args...)` 直接执行**不经 shell**，比字符串拼接安全；但 `exec.Command("sh","-c", userInput)` / `exec.Command("bash","-c", ...)` 把整串交给 shell → 注入。
- 参数注入：用户输入作为某程序危险参数（`git`/`tar`/`ffmpeg`）。
```
grep -nE 'exec\.Command|exec\.CommandContext|"sh"\s*,\s*"-c"|"bash"\s*,\s*"-c"|"cmd"\s*,\s*"/c"'
```
判定：`sh -c` + 用户输入 = 高危；纯 arg 数组 + 固定程序 + 数据参数 = 视目标程序参数面。

## G.2 模板：`text/template` vs `html/template`（XSS 关键）
- **`html/template`**：按 HTML/JS/URL 上下文**自动转义**，用于 Web 输出安全。
- **`text/template`**：**不转义**，用于 HTML 输出即 XSS。
- 常见错误：图省事用 `text/template` 渲染网页；或把 `template.HTML(userInput)`/`template.JS`/`template.URL` 强制标记为安全绕过转义。
- 模板文本用户可控 → SSTI（`html/template` 只防 XSS 不防 SSTI，用户控制模板可调用方法）。
```
grep -nE 'text/template|html/template|template\.HTML\(|template\.JS\(|template\.URL\(|Must\(template|template\.New'
```
判定：Web 响应用 `text/template` → XSS；`template.HTML(user)` → XSS；模板文本用户可控 → SSTI。

## G.3 路径遍历（见 04）
- `filepath.Join(base, userInput)` **不防** `../`，需 `filepath.Clean` + 前缀校验；`http.ServeFile(w,r,userPath)` 直接用户路径危险（应 `http.FileServer` + `http.Dir` 且注意 Clean）。
- Go 1.20+ 有 `os.Root`/`filepath.IsLocal` 辅助但需显式用。
```
grep -nE 'filepath\.Join|filepath\.Clean|http\.ServeFile|os\.Open|ioutil\.ReadFile|os\.ReadFile|http\.Dir'
```
安全写法：`p := filepath.Clean(filepath.Join(base, name)); if !strings.HasPrefix(p, base+string(os.PathSeparator)) { reject }`。

## G.4 SSRF（见 04）
`http.Get`/`http.Client.Do`/`net.Dial`/`url.Parse` + 用户 URL。Go 默认跟随重定向（`http.Client` 需自定义 `CheckRedirect` 阻断或重校验）。DNS rebinding 需在 `DialContext` 里对解析后 IP 校验。
```
grep -nE 'http\.Get|http\.Post|client\.Do|net\.Dial|url\.Parse|CheckRedirect|DialContext'
```

## G.5 SQL（见 01）
`database/sql`：`db.Query("... WHERE a=?", x)` 参数化安全；`db.Query("..."+x)`/`fmt.Sprintf` 拼接危险。GORM `db.Where("name = "+x)` 危险，`db.Where("name = ?", x)` 安全；`db.Raw`/`Exec` 拼接危险。
```
grep -nE 'db\.(Query|Exec|QueryRow)\(|Sprintf.*(SELECT|INSERT|UPDATE|DELETE)|\.Where\(|\.Raw\(|gorm'
```

## G.6 并发竞态（见 05）
Go 最常见并发问题：goroutine 间共享变量无同步、map 并发读写（直接 panic）、闭包捕获循环变量（1.22 前）、`sync` 误用。
- **用 `go test -race` / `-race` 编译** 是最有效验证。
- 业务竞态（TOCTOU、限额）见 05。
```
grep -nE 'go func|sync\.(Mutex|RWMutex|WaitGroup|Once)|atomic\.|chan |map\['
```

## G.7 `unsafe` / `cgo`（内存安全，见 07）
- `unsafe.Pointer`、指针运算、`reflect` + unsafe → 绕过类型/边界。
- `cgo`：`C.malloc`/`C.CString`(需 `C.free`)、Go/C 间传指针、GC 与 C 内存交互。
```
grep -nE 'unsafe\.Pointer|unsafe\.Sizeof|reflect\.|import "C"|C\.malloc|C\.CString|//export'
```
判定：`unsafe`/cgo 边界的长度/指针/生命周期是否正确，不可信数据能否破坏不变量（按 07 审）。

## G.8 错误处理 / panic / DoS
- 忽略 `err`（`_ = ...` 或不检查）导致逻辑漏洞（如验签错误未处理继续）。
- 未 recover 的 panic 使服务崩溃（DoS）；用户可控输入触发 panic（越界、nil 解引用、类型断言 `x.(T)` 无 ok 形式）。
- 资源耗尽：无限制读 body（`ioutil.ReadAll(r.Body)` 无 `MaxBytesReader`）、无超时。
```
grep -nE '_\s*=\s*|\.(.*)\.\(|recover\(\)|ioutil\.ReadAll|io\.ReadAll|MaxBytesReader|SetReadDeadline'
```

## G.9 反序列化（见 04）
`encoding/gob` 到可控类型、`json.Unmarshal` 到 `interface{}` + 反射调用、第三方（`mapstructure`/`yaml.v2` 旧版）。Go 反序列化 RCE 少见，重点在逻辑与类型混淆。

## G.10 认证/JWT/配置
- 中间件未 `return` 继续执行 handler（认证绕过，见 02）。
- `golang-jwt`/`jwt-go`：`Parse` 的 keyFunc 是否校验 `alg`（历史 CVE：接受 `none`/算法混淆）；是否校验 claims。
- `net/http/pprof` 注册到公开 mux（`/debug/pprof` 泄露，见 10）。
```
grep -nE 'jwt|golang-jwt|keyFunc|SigningMethod|pprof|next\.ServeHTTP|c\.Next\(\)|return$'
```

---

## Go 审计输出要点
模板类明确 `text/template` 误用或 `template.HTML` 强制标记。路径类写清是否 `Clean`+前缀校验。命令执行注明是否经 shell。并发类建议 `-race` 佐证。`unsafe`/cgo 按 07 内存主线。中间件认证绕过写清未 `return`/未 `c.Next` 阻断的具体位置。
