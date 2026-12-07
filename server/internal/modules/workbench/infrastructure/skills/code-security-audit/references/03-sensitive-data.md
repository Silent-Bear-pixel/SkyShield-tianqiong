# 第三类：敏感数据处理审计（跨语言）

关注数据在**存储、传输、日志、加密、密钥、随机数**各环节的保护。语言无关，但加密 API 与随机源按语言不同。

---

## 3.1 敏感信息明文存储或传输

### 存储
- 数据库中密码、身份证、银行卡、手机号等明文存储。
- 密码应为**慢哈希加盐**（bcrypt/scrypt/Argon2/PBKDF2），而非明文或单 MD5/SHA1。
  - PHP：`password_hash()`(bcrypt/argon2) 好；`md5($pwd)` 差。
  - Python：`bcrypt`/`argon2-cffi`/`hashlib.pbkdf2_hmac` 好；`hashlib.md5` 差。
  - .NET：`Rfc2898DeriveBytes`(PBKDF2)/`BCrypt.Net` 好；`MD5.Create` 差。
  - Go：`golang.org/x/crypto/bcrypt`/`argon2` 好；`crypto/md5` 差。
  - Rust：`argon2`/`bcrypt` crate 好。
- 敏感字段未加密落库（银行卡、密钥）。
```
grep -nE 'password|passwd|idCard|id_card|bankCard|cardNo|mobile|phone|cvv|ssn' -i
```

### 传输
- 明文 HTTP 传输凭证/敏感数据（应 HTTPS）。
- 接口把敏感字段直接返回前端（返回整个 User 对象含 `password`/`salt`/`token`）。检查 DTO/序列化是否过滤敏感字段（`@JsonIgnore`/`json:"-"`(Go)/`[JsonIgnore]`(.NET)/序列化器排除/Pydantic `exclude`）。

---

## 3.2 日志中输出敏感数据
```
grep -nE 'log|logger|Log|print|echo|Console\.|fmt\.Print|logging\.|println!'
```
对每条日志看是否打印：密码、token、身份证、银行卡、完整手机号、密钥、全量请求参数、`Authorization` 头、含敏感值 SQL、含敏感上下文异常堆栈。

修复：脱敏、禁止打印凭证、生产日志级别收敛。

---

## 3.3 弱加密 / 弱哈希算法

### 黑名单
| 算法 | 问题 | 替代 |
|------|------|------|
| MD5 | 抗碰撞破，快 → 不适合密码 | SHA-256+（完整性）；密码用 bcrypt/Argon2 |
| SHA-1 | 抗碰撞破 | SHA-256/SHA-3 |
| DES/3DES | 密钥过短 | AES-256 |
| RC4 | 流密码已破 | AES-GCM |
| ECB 模式 | 不隐藏明文模式 | GCM/CBC(随机 IV) |
| 无 IV/固定 IV/IV=key | 可预测 | 每次随机 IV |
| RSA PKCS1v1.5 加密 | 填充攻击 | OAEP |

### 审计动作（按语言加密 API）
```
grep -nE 'md5|sha1|DES|RC4|ECB|Cipher|Crypto|AES|createCipher|EVP_|MessageDigest|hashlib|System\.Security\.Cryptography|crypto/aes|RijndaelManaged'
```
重点：
- 默认模式陷阱：很多库 `AES` 默认 ECB 或需显式指定 GCM；PHP `openssl_encrypt` 需正确指定模式与 IV；.NET `RijndaelManaged`/`AesManaged` 默认 CBC 但 IV 用法常错。
- 密码哈希用裸 MD5/SHA1（即便加盐速度太快）。
- IV 是否随机、是否复用。

---

## 3.4 密钥硬编码 / 管理不当
（与 2.1 联动）
- 对称密钥/IV/RSA 私钥写死在代码或配置。
- 固定密钥：`SecretKeySpec("1234...")` 类。
- 密钥与密文同库同处；缺轮换机制。
```
grep -nE 'SecretKey|IvParameterSpec|new byte\[|key\s*=\s*["'"'"']|iv\s*=\s*["'"'"']|GenerateKey|RandomBytes'
```
修复：密钥来自 KMS/HSM/Vault；IV 随机生成随密文传输；密钥与数据分离。

---

## 3.5 不安全的随机数生成

### 高危模式
用非密码学随机源生成**安全敏感**值（token/session/密码重置/验证码/IV/盐/订单号防猜）：

| 语言 | 不安全 | 安全（CSPRNG） |
|------|--------|----------------|
| PHP | `rand`/`mt_rand`/`uniqid`/`lcg_value` | `random_bytes`/`random_int`/`openssl_random_pseudo_bytes` |
| Python | `random.*`（Mersenne Twister） | `secrets`/`os.urandom` |
| Go | `math/rand` | `crypto/rand` |
| .NET | `System.Random` | `RandomNumberGenerator`/`RNGCryptoServiceProvider` |
| C/C++ | `rand()`/`srand(time)` | OS CSPRNG/`getrandom`/`CryptGenRandom`/`BCryptGenRandom` |
| Rust | `rand` 默认 thread_rng(足够多数场景)；避免可预测种子 | `rand::rngs::OsRng`/`getrandom` |
```
grep -nE '\brand\b|mt_rand|uniqid|math/rand|System\.Random|random\.(random|randint|choice)|srand|lcg_value'
```
判定：安全场景必须用 CSPRNG；UUIDv4 一般可接受但不应作唯一密钥源；仅非安全用途的弱随机 → 误报。

---

## 3.6 TLS / 证书校验绕过导致敏感传输失效

### 高危模式（按语言）
- Python：`requests(verify=False)`、`ssl._create_unverified_context`、`urllib3` 禁用警告。
- Go：`tls.Config{InsecureSkipVerify: true}`。
- .NET：`ServerCertificateValidationCallback = (s,c,ch,e)=>true`、`HttpClientHandler.ServerCertificateCustomValidationCallback` 恒真。
- PHP：`CURLOPT_SSL_VERIFYPEER=false`、`CURLOPT_SSL_VERIFYHOST=0`、`stream_context` 关校验。
- C/C++：OpenSSL 不设 `SSL_VERIFY_PEER`、curl `CURLOPT_SSL_VERIFYPEER=0L`。
- Rust：reqwest `danger_accept_invalid_certs(true)`。
```
grep -nE 'InsecureSkipVerify|verify\s*=\s*(False|false|0)|VERIFYPEER|VERIFYHOST|_create_unverified|ServerCertificateValidation|accept_invalid_certs|SSL_VERIFY_NONE'
```

### 判定
- 仅本地测试 profile 且生产不可达 → 降级为配置风险。
- 生产链路、支付/认证/密钥服务禁用证书校验 → 中高危。

---

## 本类输出要求
明确区分"算法弱"（MD5 存密码）、"用法弱"（AES 用 ECB/IV 固定/弱随机生成 token）、"传输信任弱"（禁用证书校验）。给出 `文件:行号` + **语言** + 替代算法/配置。涉及密码存储务必建议慢哈希加盐。
