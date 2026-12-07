# 第二类：认证与授权漏洞审计（跨语言）

认证（你是谁）与授权（你能做什么）是逻辑漏洞重灾区，**语言无关**——靠对比"声明的权限模型"与"实际代码强制点"。各语言/框架的鉴权中间件不同，判定方法一致。

---

## 2.1 硬编码凭证

### 审计动作
```
grep -rniE '(password|passwd|pwd|secret|api[_-]?key|apikey|token|access[_-]?key|accesskey|private[_-]?key|client_secret|connectionstring|conn_str)\s*[:=]'
grep -rniE 'BEGIN (RSA|DSA|EC|OPENSSH|PRIVATE) '
grep -rniE '(mysql|postgres|mongodb|redis|amqp)://[^"'"'"' ]*:[^@"'"'"' ]*@'   # URL 内含口令
```
检查范围（按语言配置文件）：`.env`、`*.ini`(php.ini/config)、`settings.py`/`local_settings.py`、`appsettings*.json`/`web.config`、`config.go`/`*.yaml`、`Cargo.toml`/环境、`*.properties`、`Dockerfile`、CI 配置。

### 判定
- 真实可用口令/密钥/云 AK/SK/第三方支付密钥写死 → 高危（尤其生产配置、私钥）。
- 区分示例占位（`changeit`、`xxxxxx`）vs 真实凭证。
- 用环境变量/密钥管理引用是**好**做法；真正问题是明文写死且随源码提交（查 git 历史）。

### 修复
环境变量 / 配置中心 / KMS / Vault；密钥轮换；从 git 历史清除并吊销。

---

## 2.2 身份认证绕过

### 常见模式（跨语言）
- 过滤器/中间件**路径匹配缺陷**：白名单用 `startsWith`/`contains`/前缀匹配，导致 `/admin/../user`、`/admin;/`、大小写、`%2e`、尾部 `/`、`.json` 后缀绕过。
- 框架间**路径解析差异**（网关 vs 应用、路由中间件 vs handler）。
- 中间件只拦部分方法（拦 `GET` 不拦 `POST`）或只配部分路由。
- 调试后门 / 默认账号 / "记住我"逻辑缺陷（`if(user=="test") return true`）。
- 鉴权逻辑写在前端，后端不校验。
- **语言特性绕过**：PHP 弱类型比较导致的认证绕过（`==` 比较、`strcmp` 返回值、magic hash，见 lang-php）；Go 中间件未 `return` 继续执行；Python 装饰器顺序错误。

### 审计动作
按框架中间件定位放行白名单与鉴权判断：
```
grep -nE 'middleware|Middleware|BeforeRequest|before_request|Authorize|authorize|permitAll|AllowAnonymous|@login_required|IsAuthenticated|filter|Filter|Guard|handler'
```
重点核对：
1. 放行白名单是否过宽。
2. 路径匹配方式与框架默认解析是否有差异（`;`、`//`、`..`、尾部 `/`、编码）。
3. 鉴权分支所有"提前 return 放行"的路径。
4. 中间件是否真正阻断（Go 未 `return`、Python `return` 缺失、.NET `[AllowAnonymous]` 误用）。

---

## 2.3 越权访问（水平 / 垂直）

### 水平越权（IDOR / BOLA）
**模式**：接口用 `id`/`userId`/`orderId` 定位资源，但**只查不校验归属**。
```
grep -nE 'findById|getById|selectById|get\(id\)|\.filter\(id=|where.*id|params\[.?id|Query\("id"|route.*id'
```
对每个"按 ID 取/改/删资源"的接口，检查是否有 `WHERE id=? AND owner_id=currentUser` 或等价归属校验。**数量最多的越权类型。**

### 垂直越权（权限提升）
**模式**：普通用户能调用管理员接口；缺角色校验。检查各框架的角色注解/中间件是否覆盖所有敏感接口，是否存在"有校验接口"与"漏校验的同类接口"并存。
```
grep -nE '@PreAuthorize|Authorize\(Roles|RequirePermission|@login_required|permission_required|IsAdminUser|hasRole|hasAuthority|role ==|is_admin|isAdmin|RequireRole'
```
找出**敏感操作接口中无任何角色/权限校验**的，逐一标记。

### 验证（08）
- 先按 `08` 建立 A/B/Admin/Anonymous 凭据矩阵。
- 水平：低权用户 A 访问 B 的资源 ID，看是否返回 B 数据；保留 A→A、B→B 基线。
- 垂直：普通用户调管理员接口，看是否 200 而非 403；保留管理员基线。
- 越权 PoC 以**只读访问**为主，不修改/删除他人数据。

---

## 2.4 认证凭据处理与审计记录

- 识别认证方式：Cookie Session、JWT Bearer、API Key、OAuth/OIDC、SAML、自定义 Header、CSRF Token。
- 识别登录态来源：登录接口、刷新 token、网关注入 header、SSO 回调。
- 识别凭据绑定条件：租户、组织、设备、IP、CSRF、MFA、验证码、时间窗。
- 对越权类发现记录 A/B/Admin 角色、资源归属、关键资源 ID 与凭据类型；报告只写脱敏凭据。

**常见错误**：A 的会话搭配 B 的 CSRF Token 误判；Token 过期 401/403 误判"无越权"；用管理员验证水平越权掩盖普通边界；报告泄露完整凭据。

---

## 2.5 Session 管理缺陷

- 登录后**未重新生成 Session ID** → 会话固定（PHP `session_regenerate_id`、.NET session、各框架 session 重建）。
- Cookie 缺 `HttpOnly`/`Secure`/`SameSite`。
- Session 永不过期/超时过长；登出未真正失效服务端 Session。
- Session ID 可预测/放 URL。
```
grep -nE 'session_start|session_regenerate_id|SetCookie|set_cookie|HttpOnly|Secure|SameSite|session\[|Session\.'
```

---

## 2.6 JWT 实现缺陷

### 高危模式
1. **弱密钥**：HMAC 密钥短/字典/硬编码 → 爆破伪造。
2. **算法混淆**：接受 `alg:none`；RS256→HS256 用公钥当 HMAC 密钥。
3. **未验证签名**：只 decode 不 verify；用不验签的 parse。
4. **未校验关键声明**：`exp`/`iss`/`aud`/`sub` 未校验；逻辑只信 token 里的 `role`/`isAdmin`。
5. 敏感信息明文放 payload。
6. **`kid` 头注入**：按 `kid` 查库/读文件/拼路径 → 注入。
7. **`jku`/`x5u` 外链**：从 token 头 URL 拉 JWKS 且不限 host。
8. **无吊销/可重放**：无 `jti`、无黑名单，登出后 token 仍有效。

### 审计动作
```
grep -nE 'jwt|JWT|jsonwebtoken|jose|PyJWT|golang-jwt|System\.IdentityModel|decode\(|verify\(|HS256|RS256|alg|none|kid|jku|x5u'
```
重点：签名密钥来源（是否硬编码/弱）；是否确实验签且校验 `exp`；算法是否写死、是否信任 token 头 `alg`；`kid`/`jku`/`x5u` 使用是否受限；是否有 `jti`+吊销。

### 验证
- 改 `alg=none` 去签名；改 payload 里 `userId`/`role` 重签（若密钥已爆破）；用公钥 HS256 重签。看服务端是否接受。
- `kid` 注入、`jku`/`x5u` 改受控地址、登出后重放旧 token。
- 弱密钥离线爆破（`jwt_tool`/`hashcat -m 16500`）。

---

## 2.7 OAuth2 / OIDC 流程缺陷

- **`redirect_uri` 校验不严**：前缀匹配而非精确白名单 → `app.com.evil.com`、`app.com@evil.com` 带出 code/token。
- **`state` 缺失/不校验** → CSRF/授权码注入；OIDC `nonce` 缺失 → id_token 重放。
- **授权码非一次性/未绑定 client/redirect_uri** → code 重用/注入。
- **PKCE 缺失或可剥离**。
- **Implicit flow / `response_type=token` 残留**；token 端点 `client_secret` 校验缺失。
```
grep -nE 'redirect_uri|redirectUri|state|nonce|code_verifier|code_challenge|PKCE|response_type|grant_type|client_secret'
```
第三方回调验签面见 `09-api-security.md` §9.7。

---

## 2.8 密码重置 / 找回流程缺陷

- 重置 token **可预测**（自增/时间戳/`rand()`/MD5(邮箱)）或**永久/可重复/不一次性**。
- token **未绑定账号** → 用 A 的 token 改 B 密码。
- **多步流程步骤跳过**：直接 POST 最后一步；step token 未绑定上一步。
- **可切换目标身份**：`username`/`userId` 可控换他人。
- 改密后**未失效现有会话**。
- OTP 无限流可爆破、验证后未清可重放、不同业务共用验证码。
```
grep -nE 'resetPassword|reset_password|forgotPassword|reset_token|verifyCode|verify_code|smsCode|emailCode|uuid|rand|Random|token'
```
确认：token 是否 CSPRNG 且足熵；是否一次性+短时效+绑定账号；每步是否校验前序；改密后是否失效其他会话；OTP 是否限流用后即焚。

---

## 2.9 验证码绕过（图形 / 短信 / 邮箱 OTP / 滑块）

| 手法 | 说明 |
|------|------|
| 可省略/不校验 | 删掉 captcha 字段后端仍放行 |
| 前端校验 | 只在前端比对 |
| 用后未失效 | 校验成功未删除 → 可重复使用 |
| 长期有效/无时效 | 可慢速爆破 |
| 可爆破 | 4~6 位无尝试次数限制 |
| 响应泄露 | 响应体/头/日志返回验证码明文 |
| 固定/万能码 | 测试后门 `123456` 未下线 |
| 可预测 | 用非 CSPRNG 生成 |
| 复用/不绑定 | 换 sessionId 复用、跨场景用 |
| 校验逻辑缺陷 | 大小写不敏感、`code==null` 跳过、空值绕过 |
| 短信/邮件轰炸 | 发送接口无图形码前置+无频率限制 |
```
grep -niE 'captcha|verifyCode|verify_code|checkCode|smsCode|emailCode|imageCode|kaptcha|slider|geetest|sendSms|sendCode'
grep -niE 'equalsIgnoreCase|strcasecmp|== *null|== *None|isEmpty|is_empty|IsNullOrEmpty'
```
核对：后端强制校验、用后立即失效、有过期+尝试次数限制、绑定手机号/会话/场景、CSPRNG 生成、响应/日志不泄露、发送接口有图形码前置+频率限制。

---

## 本类输出要求
认证/授权类多为逻辑缺陷，报告需明确：**声明的权限模型** → **实际强制点缺失/可绕过之处** → **可被哪类用户利用（未登录/低权/横向）** → **所属语言/框架及其中间件**。越权类给出"用 A 账号访问 B 资源"对比验证，附 A/B/Admin/Anonymous 凭据矩阵、资源归属和脱敏凭据证据。特别注意 PHP 弱类型、Go 中间件 return、Python 装饰器顺序等语言特性导致的认证绕过（见对应 lang-*.md）。
