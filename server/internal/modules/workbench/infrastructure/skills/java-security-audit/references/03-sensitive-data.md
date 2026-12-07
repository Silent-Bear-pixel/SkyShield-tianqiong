# 第三类：敏感数据处理审计

本类关注数据在**存储、传输、日志、加密、密钥、随机数**各环节的保护是否到位。

---

## 3.1 敏感信息明文存储或传输

### 存储
审计点：
- 数据库中密码、身份证、银行卡、手机号等明文存储。
- 密码应为**慢哈希加盐**（bcrypt/scrypt/Argon2/PBKDF2），而非明文或单 MD5/SHA1。
- 敏感字段未加密落库（应加密的如银行卡、密钥）。

```
grep -nE 'password|idCard|idcard|bankCard|cardNo|mobile|phone|cvv|salary' --include=*.java -i
```
结合实体类/Mapper 看这些字段如何持久化。

### 传输
- 明文 HTTP 传输凭证/敏感数据（应 HTTPS）。
- 接口把敏感字段直接返回前端（如返回整个 User 实体含 `password`/`salt`/`token`）。检查 DTO/VO 是否过滤敏感字段，或用 `@JsonIgnore`。
```
grep -nE '@JsonIgnore|return\s+user|return\s+.*Entity|ResponseEntity'
```

---

## 3.2 日志中输出敏感数据

### 审计动作
```
grep -nE 'log(ger)?\.(info|debug|warn|error|trace)\s*\(' 
```
对每条日志，看是否打印了：密码、token、身份证、银行卡、完整手机号、密钥、`request` 全量参数、`Authorization` 头、SQL 含敏感值、异常堆栈含敏感上下文。

典型问题：
- `log.info("login user={}, pwd={}", user, pwd)`
- `log.debug("request: " + JSON.toJSONString(req))`（req 含敏感字段）
- 打印完整 JWT / Cookie / Header。

修复方向：脱敏（手机号中间四位、卡号仅留后四位）、禁止打印凭证、生产环境日志级别收敛。

---

## 3.3 弱加密 / 弱哈希算法

### 黑名单
| 算法 | 问题 | 替代 |
|------|------|------|
| MD5 | 抗碰撞已破，且快 → 不适合密码 | SHA-256+（完整性）；密码用 bcrypt/Argon2 |
| SHA-1 | 抗碰撞已破 | SHA-256/SHA-3 |
| DES / 3DES | 密钥过短/弱 | AES-256 |
| RC4 | 流密码已破 | AES-GCM |
| ECB 模式 | 不隐藏明文模式（同明文同密文） | GCM / CBC（带随机 IV） |
| 无 IV / 固定 IV / IV=key | 可预测 | 每次随机 IV |
| `RSA/ECB/PKCS1Padding` | 填充攻击风险 | OAEP |

### 审计动作
```
grep -nE 'MessageDigest\.getInstance\(\s*"(MD5|SHA-1|SHA1)"|DigestUtils\.(md5|sha1)|Cipher\.getInstance\(\s*"(DES|DESede|RC4|AES/ECB|AES)"|"DES"|"AES/ECB|/ECB/|new\s+SecretKeySpec'
```
重点：
- `Cipher.getInstance("AES")` 默认是 `AES/ECB/PKCS5Padding` → ECB，弱。应显式 `AES/GCM/NoPadding`。
- 密码哈希用裸 MD5/SHA1（即便加盐，速度太快易爆破）。
- 检查 IV 是否随机、是否复用。

---

## 3.4 密钥硬编码 / 管理不当

（与 2.1 硬编码凭证联动）
审计点：
- 对称密钥 / IV / RSA 私钥写死在代码或配置。
- `new SecretKeySpec("1234567890123456".getBytes(), "AES")` 这类固定密钥。
- 密钥与密文同库同处存放。
- 缺少密钥轮换机制。
```
grep -nE 'SecretKeySpec|IvParameterSpec|KeyGenerator|getBytes\(\)\s*,\s*"AES"|new\s+IvParameterSpec'
```
修复：密钥来自 KMS/HSM/Vault；IV 随机生成并随密文传输（非密钥）；密钥与数据分离。

---

## 3.5 不安全的随机数生成

### 高危模式
- 用 `java.util.Random` / `Math.random()` / `System.currentTimeMillis()` 生成**安全敏感**值：token、session id、密码重置链接、验证码、加密 IV/盐、订单号防猜。
- `Random` 是线性同余，可预测；种子若用时间戳更易复现。

### 审计动作
```
grep -nE 'new\s+Random\(|Math\.random\(|currentTimeMillis\(\)\s*.*token|UUID\.randomUUID'
```
判定：
- 安全场景必须用 `java.security.SecureRandom`。
- `UUID.randomUUID()` 基于 SecureRandom，一般可接受（但不应作为唯一密钥源）。
- 仅用于非安全用途（如随机打散、动画）的 `Random` → 误报，可排除。

### 验证
- 若 token/验证码由可预测随机数生成，演示在已知前序输出后预测下一个值（理论说明即可，无损）。

---

## 3.6 TLS / 证书校验绕过导致敏感传输失效

### 高危模式
- 自定义 `X509TrustManager`，`checkServerTrusted` 为空实现。
- `HostnameVerifier` 永远 `return true`。
- Apache HttpClient 使用 `NoopHostnameVerifier` / `TrustAllStrategy`。
- OkHttp 使用信任全部证书的 `sslSocketFactory`。
- 支付、SSO、OAuth、Webhook、内部服务调用禁用证书校验。

### 审计动作
```
grep -nE 'TrustManager|X509TrustManager|checkServerTrusted|HostnameVerifier|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER'
grep -nE 'SSLContext|TrustStrategy|trustAll|verify\(.*return\s+true|setHostnameVerifier|sslSocketFactory'
```

### 判定
- 仅在本地测试 profile 中启用且生产不可达，可降级为低风险/配置风险。
- 生产链路、支付/认证/密钥服务调用禁用证书校验，通常中高危。

### 修复
- 使用默认 JVM trust store 或企业 CA trust store。
- 对敏感服务启用证书钉扎或明确 CA 白名单。
- 将测试用 trust-all 代码隔离到测试源码，不随生产包发布。

---

## 本类输出要求
明确区分"算法弱"（如用 MD5 存密码）、"用法弱"（如 AES 用了 ECB、IV 固定、Random 生成 token）与"传输信任弱"（如 HTTPS 客户端禁用证书校验）。给出具体 `文件:行号` 与替代算法/配置。涉及密码存储务必建议慢哈希加盐。
