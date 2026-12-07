# 第二类：认证与授权漏洞审计

认证（Authentication，你是谁）与授权（Authorization，你能做什么）是逻辑漏洞重灾区。本类不靠单一 sink，而靠**对比"声明的权限模型"与"实际代码强制点"**。

---

## 2.1 硬编码凭证

### 审计目标
代码/配置中写死的用户名、密码、API Key、Token、密钥、数据库口令等。

### 审计动作
```
grep -rniE '(password|passwd|pwd|secret|api[_-]?key|apikey|token|access[_-]?key|accesskey|private[_-]?key|aws_secret|appsecret)\s*[:=]'
grep -rniE '(BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY)'
grep -rniE '(jdbc:[a-z]+://[^"]*password=)'
```
检查范围：`*.java`、`*.properties`、`*.yml`/`*.yaml`、`*.xml`、`Dockerfile`、`*.sh`、`application*.properties`。

### 判定
- 真实可用的口令/密钥写死 → 高危（尤其生产配置、私钥、云 AK/SK、第三方支付密钥）。
- 注意区分：示例/测试占位（`changeit`、`password`、`xxxxxx`）vs 真实凭证。
- Spring 中 `@Value("${...}")` 引用外部配置是**好**做法；真正问题是配置文件里写死且随源码提交。

### 修复方向
环境变量 / 配置中心（Nacos/Apollo）/ KMS / Vault；密钥轮换；从 git 历史中清除并吊销。

---

## 2.2 身份认证绕过

### 常见模式
- 过滤器/拦截器**路径匹配缺陷**：白名单用 `startsWith` / `contains` / 通配符不当，导致 `/api/admin/../user` 或 `/admin;/`、`/admin/`、大小写、`%2e` 绕过。
- Shiro + Spring 的 **路径匹配差异**（Shiro 用 Ant `/**`，Spring 用 `PathMatcher`）→ 经典 `CVE-2020-1957` 等认证绕过（`/xxx/..;/admin/`）。
- 拦截器只拦 `GET` 不拦 `POST`，或只配了部分 `@RequestMapping`。
- "记住我"/默认账号/调试后门（`if(user.equals("test")) return true`）。
- 鉴权逻辑写在前端，后端不校验。

### 审计动作
```
grep -nE 'addInterceptor|HandlerInterceptor|OncePerRequestFilter|Filter|FilterChain|preHandle|shiro|antMatchers|requestMatchers|permitAll|anonymous|SecurityFilterChain'
```
重点核对：
1. 拦截器/SecurityConfig 的放行白名单（`permitAll`、`anonymous`、`excludePathPatterns`）是否过宽。
2. 路径匹配方式与框架默认是否存在解析差异（`;`、`//`、`..;`、尾部 `/`、`.json` 后缀绕过）。
3. `preHandle` 返回 `true`/`false` 的所有分支，找"提前 return true"的后门。

---

## 2.3 越权访问（水平 / 垂直）

### 水平越权（IDOR / BOLA）
**模式**：接口用 `id`/`userId`/`orderId` 等直接定位资源，但**只查不校验归属**。
```java
// 危险：未校验该订单是否属于当前登录用户
@GetMapping("/order/{id}")
public Order get(@PathVariable Long id){ return orderMapper.selectById(id); }
```
审计动作：
```
grep -nE '@PathVariable|@RequestParam|selectById|getById|findById|findOne'
```
对每个"按 ID 取/改/删资源"的接口，检查是否有 `where id=? AND owner_id = currentUser` 或等价的归属校验。**这是数量最多的越权类型。**

### 垂直越权（权限提升）
**模式**：普通用户能调用管理员接口；缺少角色校验。
审计：检查 `@PreAuthorize`/`@RolesAllowed`/`@Secured`/Shiro `@RequiresRoles`/`hasRole` 是否覆盖所有敏感接口；是否存在"有注解的接口"和"漏注解的同类接口"并存。
```
grep -nE '@PreAuthorize|@PostAuthorize|@Secured|@RolesAllowed|@RequiresRoles|@RequiresPermissions|hasRole|hasAuthority|hasPermission'
```
找出**敏感操作接口中没有任何上述注解/校验**的，逐一标记。

### 验证（08）
- 验证前先按 `08-verification.md` 的 **8.2 认证凭据处理规范** 建立 A/B/Admin/Anonymous 凭据矩阵，记录角色、资源归属、凭据类型和脱敏格式。
- 水平：用低权用户 A 的会话访问 B 的资源 ID，看是否返回 B 的数据；同时保留 A 访问 A 资源、B 访问 B 资源的基线请求。
- 垂直：用普通用户会话调用管理员接口，看是否 200 而非 403；同时保留管理员访问同一接口的基线请求。
- 越权 PoC 以**只读访问**证明为主（如查询/下载他人资源 ID），不要用验证流程去修改、删除他人订单/资料/余额。

---

## 2.4 认证凭据处理与审计记录

认证/授权类验证必须把"身份"和"凭据"作为证据链的一部分处理，避免混用会话或泄露真实 secret。

### 审计动作
- 识别认证方式：Cookie Session、JWT Bearer、API Key、OAuth/OIDC、SAML、Shiro rememberMe、自定义 Header、CSRF Token。
- 识别登录态来源：登录接口、刷新 token 接口、网关注入 header、单点登录回调、移动端签名。
- 识别凭据绑定条件：租户、组织、设备、IP、User-Agent、CSRF、MFA、验证码、时间窗。
- 对越权类发现，记录 A/B/Admin 的角色、资源归属、关键资源 ID 与凭据类型；报告中只写脱敏凭据。

### 常见错误
- A 的 Cookie 搭配 B 的 CSRF Token 导致误判。
- Token 过期导致 401/403，被误判为"无越权"。
- 用管理员账号验证水平越权，掩盖普通用户边界。
- 报告中泄露完整 `Authorization`、`JSESSIONID`、`rememberMe`、`refresh_token`。

### 输出要求
报告中的请求包保留认证 Header/Cookie 名称，但值必须脱敏：
```
Authorization: Bearer <USER_A_TOKEN_REDACTED>
Cookie: JSESSIONID=<USER_A_SESSION_REDACTED>
X-CSRF-Token: <USER_A_CSRF_TOKEN_REDACTED>
```

---

## 2.5 Session 管理缺陷

审计点：
- 登录后**未重新生成 Session ID** → 会话固定（Session Fixation）。看登录成功处是否 `request.changeSessionId()` 或 `session.invalidate()`+新建。
- Cookie 缺少 `HttpOnly` / `Secure` / `SameSite`：检查 `server.servlet.session.cookie.*` 配置、`Cookie.setHttpOnly`。
- Session 永不过期 / 超时过长。
- 登出未真正失效服务端 Session（仅删前端 Cookie）。
- Session ID 可预测 / 放入 URL。

```
grep -nE 'getSession|setHttpOnly|setSecure|SameSite|changeSessionId|invalidate|maxInactiveInterval|JSESSIONID'
```

---

## 2.6 JWT 实现缺陷

### 高危模式
1. **弱密钥**：HMAC 密钥太短/字典词/硬编码（`secret`、`123456`）→ 可爆破后伪造任意身份。
2. **算法混淆**：
   - `alg: none` 被接受 → 无签名伪造。
   - RS256→HS256 混淆：服务端用 RSA **公钥**作为 HMAC 密钥验签，攻击者用已知公钥签发任意 token。
3. **未验证签名**：只 `decode`/`parse` payload 不 `verify`；或 `parseClaimsJwt`（无签名）误用为 `parseClaimsJws`。
4. **未校验关键声明**：`exp`(过期)、`iss`、`aud`、`sub` 未校验；逻辑只信任 token 里的 `role`/`isAdmin`。
5. 敏感信息明文放进 JWT payload（Base64 非加密）。
6. **`kid` 头注入**：服务端按 token 头的 `kid` 取验签密钥时，若 `kid` 用于查 DB / 读文件 / 拼路径 → SQLi / 路径穿越（`kid: ../../dev/null` 配空密钥伪造）/ LDAP 注入，进而控制验签密钥伪造签名。
7. **`jku` / `x5u` 外链**：服务端从 token 头的 `jku`/`x5u` URL 拉取 JWKS 公钥验签，且不限制 host → 攻击者指向自己控制的 JWKS 端点，用自有私钥签发任意 token。
8. **无吊销 / 可重放**：JWT 无 `jti`、无服务端黑名单/吊销列表 → 登出后 token 仍有效、被盗 token 无法作废；`exp` 过长放大影响。

### 审计动作
```
grep -nE 'Jwts|JWT|JwtBuilder|parseClaimsJws|parseClaimsJwt|setSigningKey|SignatureAlgorithm|HS256|HS512|RS256|decode\(|verify\(|none'
grep -nE 'getKeyId|\.kid|getHeader\("kid"\)|jku|x5u|JwkProvider|UrlJwkProvider|getHeaderClaim'
```
重点：
- 找签名密钥来源（是否硬编码/弱）。
- 找验签调用，确认确实验签且校验了 `exp`。
- 找算法是否写死、是否信任 token 头里的 `alg`。
- **找 `kid`/`jku`/`x5u` 的使用**：`kid` 是否进了 SQL/文件/路径；`jku`/`x5u` 拉取公钥是否限制 host 白名单。
- 找是否有 `jti` + 吊销/黑名单机制，登出是否使 token 失效。

### 验证
- 抓取一个合法 JWT，尝试：改 `alg=none` 去签名；改 payload 里的 `userId`/`role` 重签（若密钥已爆破）；用公钥 HS256 重签。看服务端是否接受。
- `kid` 注入：构造 `kid: ../../../dev/null` 等指向可预测/空内容的密钥，配对应签名；或在 `kid` 处注入 SQLi 探测。
- `jku`/`x5u`：改为受控 JWKS 地址，用自有私钥签发，看是否被接受。
- 重放：登出后用旧 token 再次请求，看是否仍有效。
- 弱密钥用字典离线爆破（如 `jwt_tool`、`hashcat -m 16500`）。

---

## 2.7 OAuth2 / OIDC 流程缺陷

委托授权与单点登录的逻辑缺陷，常导致**账号接管**。第三方回调验签面见 `09-api-security.md` §9.7，本节关注协议流程强制点。

### 高危模式
- **`redirect_uri` 校验不严**：用 `startsWith`/`contains`/前缀匹配而非**精确白名单** → `https://app.com.evil.com`、`https://app.com@evil.com`、开放重定向跳板带出 `code`/`token`。
- **`state` 缺失/不校验** → CSRF（强制登录到攻击者账号 / 授权码注入）。OIDC 的 `nonce` 缺失 → id_token 重放。
- **授权码（code）非一次性 / 未与 client 绑定 / 未与 `redirect_uri` 绑定** → code 重用、授权码注入（把受害者 code 注入攻击者会话）。
- **PKCE 缺失或可剥离**（公共客户端不强制 `code_challenge`，或服务端不校验 `code_verifier`）。
- **Implicit flow**（token 走 URL fragment）、`response_type=token` 残留。
- **token 端点信任不足**：`client_secret` 校验缺失、`grant_type` 混用。
- **`prompt=none` / 静默授权**滥用、scope 提升未二次确认。

### 审计动作
```
grep -nE 'redirect_uri|redirectUri|state|nonce|code_verifier|code_challenge|PKCE|response_type|grant_type|client_secret|authorization_code'
grep -nE 'OAuth2|AuthorizationRequest|OAuth2AuthorizationRequest|getAuthorizationUri|ClientRegistration'
```
确认：`redirect_uri` 是否精确白名单匹配；`state`/`nonce` 是否生成且回调强制校验；code 是否一次性并绑定 client+redirect_uri；公共客户端是否强制 PKCE。

---

## 2.8 密码重置 / 找回流程缺陷

高频账号接管入口。重点是**重置凭据（token/验证码）的熵、绑定、时效、一次性**与**多步流程的步骤完整性**。

### 高危模式
- 重置 token **可预测**（自增 ID、时间戳、`Random`、MD5(邮箱)）或**永久有效 / 可重复使用 / 不一次性**。
- token **未与账号绑定** → 用 A 申请的 token 改 B 的密码（重置越权）。
- **多步流程步骤跳过**：直接 POST 最后一步（设新密码）绕过"验证短信/邮箱"步；step token 未绑定上一步结果。
- **可切换目标身份**：重置流程中 `username`/`phone`/`userId` 可控，换成他人。
- 重置/改密后**未失效现有会话**（旧 Session/JWT 仍可用）。
- 验证码维度：6 位 OTP 无限流可爆破、验证后未清 session 可重放、不同业务共用验证码。

### 审计动作
```
grep -nE 'resetPassword|forgotPassword|retrievePassword|resetToken|verifyCode|smsCode|emailCode|UUID|nextInt|currentTimeMillis'
```
确认：token 是否 `SecureRandom`/UUID 且足够熵；是否一次性 + 短时效 + 绑定账号；多步流程每步是否校验前序 step token；改密后是否 `invalidate` 其他会话；OTP 是否限流且用后即焚。

---

## 2.9 验证码绕过（图形 / 短信 / 邮箱 OTP / 滑块）

验证码是登录、注册、找回、短信发送、敏感操作的关键前置防线，**实现缺陷极高频**。本节列典型绕过手法，审计时逐项核对。

### 高危模式（绕过手法清单）
| 手法 | 说明 |
|------|------|
| **可省略 / 不校验** | 验证码字段为空、不传该参数、删掉请求里的 captcha 字段，后端仍放行（最常见）|
| **前端校验** | 验证码只在前端 JS 比对，后端不验 |
| **用后未失效** | 校验成功后未从 session/Redis 删除 → 同一验证码可**重复使用**（撞库、批量） |
| **长期有效 / 无时效** | 验证码无过期时间或过期过长，可慢速爆破 |
| **可爆破** | 4~6 位数字 OTP 无尝试次数限制、无锁定 → 直接遍历 |
| **响应泄露** | 接口响应体/响应头/调试日志直接返回验证码或 `code` 明文（短信接口返回 smsCode） |
| **固定 / 万能码** | 测试后门 `123456`、`8888`、`debug` 万能验证码未下线 |
| **可预测** | 验证码用 `Random`/时间戳/自增生成，非 `SecureRandom` |
| **复用 sessionId / 不绑定** | 验证码与手机号/会话/业务场景不绑定 → 用 A 场景的码过 B 场景；或换 sessionId 复用 |
| **校验逻辑缺陷** | 大小写不敏感缩小空间、`equalsIgnoreCase` + 短码、空值与 null 判断绕过、`code==null` 时跳过校验 |
| **图形码 OCR / 复用** | 图形码过于简单可 OCR；同一张码不刷新可批量识别一次用多次 |
| **滑块 / 行为码** | 只校验前端轨迹、服务端不校验、固定通过参数（`success=true`）、轨迹可重放 |
| **短信/邮件轰炸** | 发送验证码接口本身无图形码前置、无同号码/IP 频率限制 → 轰炸（与 `09` §9.4 资源消耗呼应） |

### 审计动作
```
grep -niE 'captcha|verifyCode|verifycode|checkCode|smsCode|emailCode|imageCode|kaptcha|slider|geetest|getCode|sendSms|sendCode'
grep -niE 'equalsIgnoreCase|\.equals\(|== *null|isEmpty\(\)|isBlank\(\)'   # 校验分支里的绕过点
```
对每个验证码校验点核对：(1) 后端是否强制校验、不可省略；(2) 校验成功后是否**立即失效**；(3) 是否有过期时间与**尝试次数限制**；(4) 是否与手机号/会话/场景绑定；(5) 生成是否 `SecureRandom`；(6) 响应/日志是否泄露码值；(7) 发送接口是否有图形码前置 + 频率限制。

### 判定
- 可省略 / 前端校验 / 用后不失效 / 响应泄露 → 直接削弱或废掉验证码，按中高危。
- 仅"码偏弱但有限流 + 用后即焚 + 绑定场景" → 视整体强度定级。

### 验证（授权范围内）
- 移除/置空 captcha 字段重放，看是否仍成功。
- 同一验证码连续提交两次，看第二次是否仍被接受（未失效）。
- OTP 无限流时小范围遍历（注意只在测试账号、避免轰炸真实用户）。
- 检查发送验证码接口响应体是否回显码值。

---

## 本类输出要求
认证/授权类多为逻辑缺陷，报告中需明确：**声明的权限模型** → **实际强制点缺失/可绕过之处** → **可被哪类用户利用（未登录/低权/横向）**。越权类务必给出"用 A 账号访问 B 资源"的对比验证，并附 A/B/Admin/Anonymous 凭据矩阵、资源归属和脱敏后的 Cookie/Token/CSRF 证据。
