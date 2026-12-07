# 第十类：安全配置与部署基线（跨语言）

关注框架、HTTP、安全头、Cookie、CORS、调试接口、运维端点、TLS、容器/云原生、编译加固。很多问题不在业务代码 sink，而在配置默认值、profile 和部署清单。

---

## 10.1 CORS 配置错误
### 高危模式
- `Access-Control-Allow-Origin: *` 与 `Allow-Credentials: true` 组合。
- 动态反射 `Origin` 未白名单。
- 各框架：PHP `header("Access-Control-Allow-Origin: *")`、Python flask-cors `origins='*'`+credentials、Go `cors.AllowAllOrigins`、.NET `AllowAnyOrigin().AllowCredentials()`（.NET 会抛错但旧代码绕开）。
```
grep -nE 'Access-Control-Allow-Origin|AllowCredentials|AllowAnyOrigin|allowedOrigins|CORS|cors|Cross-Origin'
```
修复：精确域名白名单，不用通配符授权凭证；仅对确需跨域接口开放。

---

## 10.2 安全响应头缺失或错误
| Header | 目标 |
|--------|------|
| `Strict-Transport-Security` | 强制 HTTPS |
| `Content-Security-Policy` | 降低 XSS 影响 |
| `X-Content-Type-Options: nosniff` | 防 MIME 嗅探 |
| `X-Frame-Options`/CSP `frame-ancestors` | 防点击劫持 |
| `Referrer-Policy` | 减少敏感 URL 泄露 |
| `Cache-Control: no-store` | 敏感页面不缓存 |
```
grep -nE 'Strict-Transport|Content-Security-Policy|X-Frame-Options|X-Content-Type|Referrer-Policy|Cache-Control|helmet|secure_headers'
```
判定：管理后台、登录、个人信息、订单、支付页缺防缓存/防点击劫持通常至少低/中风险；CSP 含 `unsafe-inline`/`unsafe-eval` 不视为有效防护。

---

## 10.3 Cookie 与 Session 安全属性
- `HttpOnly`（防脚本读会话）、`Secure`（仅 HTTPS）、`SameSite=Lax/Strict`（缓解 CSRF）。
- Cookie 域/路径不过宽（`.example.com` 子域接管风险）。
- 会话过期、登录换 Session ID、登出服务端失效见 `02-auth.md`。
```
grep -nE 'HttpOnly|Secure|SameSite|setcookie|SetCookie|set_cookie|cookie\.|session\.cookie|CookieOptions'
```

---

## 10.4 调试、管理与运维端点暴露（按语言/框架）
| 语言/框架 | 高危端点/开关 |
|-----------|---------------|
| PHP | `phpinfo()`、`display_errors=On`、Xdebug 远程、`.git`/`.env` 可访问、composer dev 依赖入生产、adminer/phpMyAdmin |
| Python | Flask `debug=True`(Werkzeug console PIN RCE)、Django `DEBUG=True`+`ALLOWED_HOSTS=*`、Django admin 弱口令、Jupyter 未授权、Celery flower |
| Go | `net/http/pprof` 注册到公开 mux(`/debug/pprof`)、expvar、gops |
| .NET | 开发者异常页(`UseDeveloperExceptionPage`)、`customErrors=Off`、Swagger 生产开、ELMAH、trace.axd、web.config 泄露 |
| C/C++ 服务 | 调试符号、`/proc` 暴露、管理端口无鉴权 |
| 通用中间件 | Prometheus `/metrics`、健康检查泄露、Actuator 类、消息队列/DB 管理面 |
```
grep -nE 'phpinfo|display_errors|debug\s*=\s*(True|true)|DEBUG\s*=\s*True|pprof|expvar|DeveloperExceptionPage|customErrors|swagger|/metrics|trace\.axd'
```
判定：生产暴露敏感调试/运维端点且无鉴权=高危（Flask debugger PIN、pprof 内存泄露、dev exception page 泄露堆栈/配置）。

---

## 10.5 Host Header、代理与 URL 生成配置
- 用 `Host`/`X-Forwarded-Host`/`X-Forwarded-Proto` 生成密码重置链接、OAuth 回调、邮件链接 → 链接投毒。
- 反向代理信任任意 `X-Forwarded-*` → 重定向/鉴权绕过。
- 未配置可信代理列表。
```
grep -nE 'X-Forwarded-Host|X-Forwarded-For|X-Forwarded-Proto|getHost|Request\.Host|Host header|trusted.?prox|ForwardedHeaders'
```
修复：外部 URL 用配置的 canonical base URL；仅在可信代理后启用 forwarded header 并在网关清洗。

---

## 10.6 HTTP 请求走私与解析差异
- 自研网关/中间件/容器/反代对 `Content-Length`/`Transfer-Encoding`/路径分号/双斜杠/编码路径解析不一致。
- 鉴权组件与业务路由路径匹配不一致。
```
grep -nE 'Content-Length|Transfer-Encoding|proxy|Proxy|gateway|reverse|normalize|decode'
```
源码层通常只能标"配置风险/需运行时验证"；验证在授权环境用畸形报文谨慎确认。

---

## 10.7 TLS / HTTPS 配置
- 服务端：禁用 TLS 1.0/1.1、弱套件、HTTP 明文登录；HSTS。
- 客户端禁用证书校验见 `03-sensitive-data.md` §3.6。
```
grep -nE 'TLSv1|TLS1_0|ssl_protocols|MinVersion|SslProtocols|cipher|weak'
```

---

## 10.8 容器、云原生与部署清单
审计对象：`Dockerfile`、`docker-compose.yml`、K8s YAML、Helm values、启动脚本、CI/CD。
### 高危模式
- 容器 root 运行、特权模式、挂载 Docker socket、宿主机敏感目录。
- 镜像写死密钥、`.env` 提交、构建日志泄露 token。
- K8s：`hostNetwork`/`hostPID`/`privileged`/`allowPrivilegeEscalation`、过宽 RBAC、Secret 明文。
- 服务公网暴露：NodePort/LoadBalancer 暴露管理端口、数据库、消息队列。
```
grep -nE 'FROM |USER |privileged|hostNetwork|hostPID|allowPrivilegeEscalation|runAsUser|readOnlyRootFilesystem'
grep -nE 'docker\.sock|/var/run|hostPath|ClusterRole|cluster-admin|NodePort|LoadBalancer|SECRET|PASSWORD|TOKEN|\.env'
```
修复：非 root、只读根文件系统、最小 RBAC、Secret 外部化、限制公网服务、镜像/依赖扫描。

---

## 10.9 编译加固与语言运行时安全选项（C/C++/Rust/native 专项）
源码/构建脚本层确认是否启用加固；缺失会放大内存漏洞影响（见 07）。
| 选项 | 作用 | 检查 |
|------|------|------|
| `-fstack-protector[-all/-strong]` | 栈金丝雀防栈溢出 | 编译 flag |
| `-D_FORTIFY_SOURCE=2/3` | 缓冲区函数加固 | 编译 flag + 优化级别 |
| RELRO(`-Wl,-z,relro,-z,now`) | GOT 保护 | 链接 flag |
| PIE(`-fPIE -pie`) / ASLR | 地址随机化 | 编译/链接 + 系统 |
| NX/DEP | 栈不可执行 | 默认多数开启，确认未 `-z execstack` |
| CFG/Control Flow Guard(Win) | 控制流完整性 | `/guard:cf` |
| Rust `overflow-checks` | 整数溢出 panic（release 默认关） | `Cargo.toml [profile]` |
```
grep -nE 'stack-protector|_FORTIFY_SOURCE|relro|-pie|-fPIE|execstack|guard:cf|overflow-checks|-fsanitize'
```
判定：安全敏感的 native 服务缺栈保护/FORTIFY/RELRO/PIE 应作为加固项列出；Rust release 默认关整数溢出检查在金融/长度计算处需显式 checked 运算。

---

## 10.10 日志、监控与告警缺失
- 登录失败、权限拒绝、敏感操作、支付回调、密钥变更、管理员操作无审计日志。
- 日志无 traceId/userId/ip/ua 无法追溯。日志泄露敏感数据见 `03`。
```
grep -nE 'login|forbidden|denied|admin|pay|refund|withdraw|apikey|secret|audit|traceId|MDC|log'
```
通常不是直接漏洞，但放大入侵影响；对支付/权限/密钥/管理操作缺审计列为中/低风险或加固项。

---

## 通用输出
安全配置类发现写清：配置位置（`*.env`/`settings`/`web.config`/`appsettings`/网关/部署清单/编译脚本）、暴露面（公网/内网/仅本机，是否需登录）、实际风险（信息泄露、跨域读数据、会话被盗、管理端点操作、链路投毒、供应链/容器逃逸/内存利用前提）、验证状态（配置确认/运行时已验证/需部署环境确认）。
