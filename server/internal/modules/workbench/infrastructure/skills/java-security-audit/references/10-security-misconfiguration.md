# 第十类：安全配置与部署基线

本类关注框架、HTTP、安全头、Cookie、CORS、调试接口、运维端点、TLS、容器/云原生和日志监控配置。很多问题不在业务代码 sink，而在配置默认值、profile 和部署清单。

---

## 10.1 CORS 配置错误

### 高危模式
- `Access-Control-Allow-Origin: *` 与 `Allow-Credentials: true` 组合。
- `@CrossOrigin("*")`、`allowedOrigins("*")`、`allowedOriginPatterns("*")` 用在需要 Cookie/Token 的接口。
- 动态反射 `Origin`，未做白名单。

### 审计动作
```
grep -nE '@CrossOrigin|CorsConfiguration|allowedOrigins|allowedOriginPatterns|allowCredentials|addCorsMappings|CorsFilter'
grep -nE 'Access-Control-Allow-Origin|Access-Control-Allow-Credentials'
```

### 修复
- 精确域名白名单，不使用通配符授权凭证。
- 仅对确需跨域的接口开放 CORS；预检方法与头部最小化。

---

## 10.2 安全响应头缺失或错误

### 检查项
| Header | 目标 |
|--------|------|
| `Strict-Transport-Security` | 强制 HTTPS |
| `Content-Security-Policy` | 降低 XSS 影响 |
| `X-Content-Type-Options: nosniff` | 防 MIME 嗅探 |
| `X-Frame-Options` / CSP `frame-ancestors` | 防点击劫持 |
| `Referrer-Policy` | 减少敏感 URL 泄露 |
| `Cache-Control: no-store` | 敏感页面/响应不缓存 |
| `Permissions-Policy` | 收敛浏览器能力 |

### 审计动作
```
grep -nE 'headers\(\)|contentSecurityPolicy|frameOptions|httpStrictTransportSecurity|xssProtection|cacheControl'
grep -nE 'Strict-Transport-Security|Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|Referrer-Policy|Cache-Control'
```

### 判定
- 管理后台、登录、个人信息、订单、支付等页面缺少防缓存和防点击劫持，通常至少低/中风险。
- CSP 不应直接写 `unsafe-inline`/`unsafe-eval` 后视为有效防护，需结合页面实际。

---

## 10.3 Cookie 与 Session 安全属性

### 检查项
- `HttpOnly`：防止脚本读取会话 Cookie。
- `Secure`：仅 HTTPS 发送。
- `SameSite=Lax/Strict`：缓解 CSRF。
- Cookie 域和路径不应过宽，如 `.example.com` 导致子域接管风险。
- 会话过期、登录后换 Session ID、登出服务端失效见 `02-auth.md`。

### 审计动作
```
grep -nE 'server\.servlet\.session\.cookie|setHttpOnly|setSecure|SameSite|ResponseCookie|CookieSerializer'
grep -nE 'domain=|cookie\.domain|cookie\.path|max-age|Max-Age'
```

---

## 10.4 Actuator、Swagger、调试与管理端点暴露

### 高危端点
- Spring Actuator：`/actuator/env`、`/actuator/heapdump`、`/actuator/logfile`、`/actuator/jolokia`、`/actuator/gateway`、`/actuator/refresh`。
- Swagger/Knife4j/Springdoc：接口资产与模型泄露，可能暴露调试接口。
- H2 Console、Druid Monitor、Jolokia、Spring Boot Admin、Arthas tunnel。
- Devtools、热加载、debug profile、测试账号/Mock 接口。

### 审计动作
```
grep -nE 'management\.endpoints\.web\.exposure\.include|management\.endpoint|actuator|jolokia|heapdump|gateway'
grep -nE 'swagger|knife4j|springdoc|h2\.console|druid|devtools|debug=true|spring-boot-admin|arthas'
grep -nE '@Profile|spring\.profiles\.active|application-(dev|test|local|prod)'
```

### 判定
- 生产暴露敏感 actuator 且无鉴权 = 高危。
- 只暴露 `health/info` 且信息脱敏 = 通常可接受。

---

## 10.5 Host Header、代理与 URL 生成配置

### 高危模式
- 使用 `Host` / `X-Forwarded-Host` / `X-Forwarded-Proto` 生成密码重置链接、OAuth 回调、邮件链接。
- 反向代理信任任意 `X-Forwarded-*`，导致重定向、链接投毒、鉴权绕过。
- 未配置可信代理列表。

### 审计动作
```
grep -nE 'getHeader\("(Host|X-Forwarded-Host|X-Forwarded-Proto|Forwarded)"\)'
grep -nE 'ServletUriComponentsBuilder|fromCurrentRequest|fromHttpRequest|XForwardedHeaderFilter|ForwardedHeaderFilter'
grep -nE 'server\.forward-headers-strategy|use-forward-headers|trusted'
```

### 修复
- 外部 URL 使用配置中的 canonical base URL。
- 仅在可信代理之后启用 forwarded header，并在网关层清洗外部传入的转发头。

---

## 10.6 HTTP 请求走私与解析差异风险

### 关注点
- 自研网关、Filter、Servlet 容器、反向代理之间对 `Content-Length` / `Transfer-Encoding` / 路径分号 `;` / 双斜杠 / 编码路径解析不一致。
- Spring Security / Shiro / 网关与 Controller 路径匹配不一致。

### 审计动作
```
grep -nE 'Tomcat|Undertow|Jetty|Netty|Gateway|Zuul|Spring Cloud Gateway'
grep -nE 'antMatchers|requestMatchers|mvcMatchers|PathPatternParser|UrlPathHelper|removeSemicolonContent'
grep -nE 'allowSemicolon|decode|normalize|Content-Length|Transfer-Encoding'
```

### 输出要求
源码层通常只能标为"配置风险/需运行时验证"；验证必须在授权环境用畸形报文谨慎确认。

---

## 10.7 TLS / HTTPS 客户端与服务端配置

### 服务端
- 禁用 TLS 1.0/1.1、弱套件、HTTP 明文登录。
- HSTS 在全站 HTTPS 稳定后开启。

### Java 客户端危险写法
- 全信任 `TrustManager`。
- `HostnameVerifier` 永远返回 `true`。
- Apache HttpClient `NoopHostnameVerifier`。
- OkHttp 信任全部证书。

### 审计动作
```
grep -nE 'TrustManager|X509TrustManager|checkServerTrusted|HostnameVerifier|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER'
grep -nE 'SSLContext|TrustStrategy|trustAll|verify\(.*return\s+true|setHostnameVerifier'
grep -nE 'server\.ssl|ssl\.enabled|https|TLSv1|TLSv1\.1|cipher'
```

### 判定
客户端禁用证书校验会让内部调用、支付/SSO/回调校验被中间人攻击，通常中高风险。

---

## 10.8 容器、云原生与部署清单

### 审计对象
`Dockerfile`、`docker-compose.yml`、Kubernetes YAML、Helm values、启动脚本、CI/CD 配置。

### 高危模式
- 容器 root 运行、特权模式、挂载 Docker socket、宿主机敏感目录。
- 镜像内写死密钥、`.env` 提交、构建日志泄露 token。
- Kubernetes：`hostNetwork`、`hostPID`、`privileged`、`allowPrivilegeEscalation`、过宽 RBAC、Secret 明文落库/提交。
- 服务公网暴露：NodePort/LoadBalancer 暴露管理端口、数据库、消息队列。

### 审计动作
```
grep -nE 'FROM |USER |privileged|hostNetwork|hostPID|allowPrivilegeEscalation|runAsUser|readOnlyRootFilesystem'
grep -nE 'docker\.sock|/var/run|hostPath|ClusterRole|cluster-admin|NodePort|LoadBalancer'
grep -nE 'SECRET|PASSWORD|TOKEN|ACCESS_KEY|PRIVATE KEY|\.env'
```

### 修复
- 非 root、只读根文件系统、最小权限 RBAC、Secret 外部化、限制公网服务、镜像与依赖扫描。

---

## 10.9 日志、监控与告警缺失

### 关注点
- 登录失败、权限拒绝、敏感操作、支付回调、密钥变更、管理员操作无审计日志。
- 只记录业务成功日志，不记录异常安全事件。
- 日志无 traceId/userId/ip/userAgent，无法追溯。
- 日志泄露敏感数据见 `03-sensitive-data.md`。

### 审计动作
```
grep -nE 'login|logout|forbidden|denied|admin|pay|refund|withdraw|apikey|secret|password'
grep -nE 'audit|securityLog|traceId|MDC|logger|log\.'
```

### 判定
这类通常不是直接漏洞，但会放大入侵影响；对支付、权限、密钥、管理操作缺少审计可列为中/低风险或加固项。

---

## 通用输出
安全配置类发现要写清：
- 配置位置：`application*.yml`、SecurityConfig、网关配置、部署清单等。
- 暴露面：公网/内网/仅本机，是否需要登录。
- 实际风险：信息泄露、跨域读数据、会话被盗、管理端点操作、链路投毒、供应链/容器逃逸前提。
- 验证状态：配置确认、运行时已验证或需部署环境确认。
