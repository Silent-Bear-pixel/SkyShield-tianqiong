# 单条漏洞条目模板 (Finding Snippet)

每个漏洞条目复制以下结构。**7 个必备字段一个都不能少**；不适用的字段写"不适用"并说明原因，绝不留空或编造。

---

```markdown
### [漏洞编号] 漏洞名称

> 例：### [SQLI-001] 用户查询接口 SQL 注入（MyBatis ${} 拼接）

| 项 | 内容 |
|----|------|
| 漏洞编号 | SQLI-001 |
| 漏洞类别 | 第一类 注入 / SQL 注入 |
| 严重等级 | 高危 |
| CWE | CWE-89 |
| 验证结论 | 已验证可利用 / 部分确认 / 仅源码确认 / 源码无法判定需运行时 / 无法复现(疑似误报) |

#### 1. 漏洞名称
<简明名称，含类型 + 位置/接口。>

#### 2. 产生原因 / 代码位置
**根因**：<为什么会有这个漏洞，框架/写法层面的原因。>

**代码位置**：
- 入口 (Source)：`src/main/java/.../XxxController.java:42` — `@RequestParam String keyword`
- 汇聚 (Sink)：`src/main/resources/mapper/XxxMapper.xml:18` — `ORDER BY ${keyword}`

**数据流 (source→sink)**：
```
keyword (@RequestParam, Controller:42)
  → service.search(keyword) (Service:30)
  → mapper.search(keyword) (Mapper 接口:12)
  → ORDER BY ${keyword} (Mapper.xml:18)  ← 字符串拼接，无参数化
```

**业务/API 语义证据（第五类、第九类及支付/回调类必填）**：

| 项 | 结论 |
|----|------|
| 主体/租户 → 资源/操作 | <谁以何种身份对哪个对象/字段执行什么操作> |
| 权威字段来源 | <金额、owner、tenant、status、currency 等来自客户端/本地数据库/第三方的哪一处> |
| 前置条件与状态转换 | `<before --event--> after`；<是否可跳步、回退、乱序> |
| 被破坏的不变量 | <金额/币种/累计退款/库存/次数/归属/唯一性等关系> |
| 副作用与事务边界 | <入账、发货、发券、消息、外部调用；何时提交/ACK> |
| 幂等/并发/失败补偿 | <幂等键绑定、唯一约束、条件更新、重试、对账或补偿> |

> 非第五类/第九类发现逐项写“不适用”。不得用“接口有鉴权”“已调用验签函数”等笼统描述替代上述证据。

**关键代码**：
```java
// XxxController.java:42
@GetMapping("/search")
public List<User> search(@RequestParam String keyword) {
    return userService.search(keyword);
}
```
```xml
<!-- XxxMapper.xml:18 -->
SELECT * FROM users ORDER BY ${keyword}
```

**现有防护 / 绕过分析**：
- 现有防护：<列出过滤/白名单/编码/参数化/鉴权/限流位置；没有则写"未发现有效防护">。
- 绕过结论：<有效防护 / 可绕过 / 防护不足 / 待运行时验证>。
- 分析依据：<说明上下文是否匹配、正则是否锚定、是否存在二次解码/路径规范化/重定向/编码大小写等绕过面>。

#### 3. 漏洞 PoC
**HTTP 原始请求报文**：
```
GET /search?keyword=id,(SELECT(SLEEP(5))) HTTP/1.1
Host: target.example.com
User-Agent: audit
Accept: */*

```
**curl 命令**：
```bash
curl -i -s -G 'http://target.example.com/search' \
  --data-urlencode 'keyword=id,(SELECT(SLEEP(5)))'
```

#### 4. 测试环境验证结果
**结论**：<已验证可利用 / …>

**认证凭据 / 测试身份（如适用）**：
| 标识 | 角色/权限 | 资源归属/样例资源 ID | 凭据类型 | 报文占位 |
|------|-----------|----------------------|----------|----------|
| User A | <攻击者身份> | <A 资源> | <Cookie/Bearer/API Key> | `<USER_A_TOKEN_REDACTED>` |
| User B | <资源所有者> | <B 资源> | <Cookie/Bearer/API Key> | `<USER_B_TOKEN_REDACTED>` |
| Admin | <高权基线> | <管理资源> | <Cookie/Bearer> | `<ADMIN_TOKEN_REDACTED>` |

> 非认证/越权类漏洞可写"不适用"。禁止在报告中写入完整 Cookie、Token、API Key、密码、验证码；但必须保留凭据头/参数名/cookie 名称与身份占位符，不能整行删除。

**发出的 HTTP 格式请求包**：
```http
GET /search?keyword=id%2C(SELECT(SLEEP(5))) HTTP/1.1
Host: target.example.com
Authorization: Bearer <USER_A_TOKEN_REDACTED>
Cookie: JSESSIONID=<USER_A_SESSION_REDACTED>; tenantId=1001
X-CSRF-Token: <USER_A_CSRF_TOKEN_REDACTED>

```
> 认证/越权类请求在此处加入脱敏后的 `Authorization`、`Cookie`、`X-CSRF-Token` 等凭据头。保留实际测试参数、payload、资源 ID、query/body/form/json/multipart 字段；只脱敏 secret 值，不删除参数或凭据字段。非认证类不需要凭据头。

**返回的 HTTP 格式返回包**：
```http
HTTP/1.1 200 OK
Content-Type: application/json
X-Response-Time: 5021ms

[{"id":1,"name":"alice"}]
```
**判定依据**：注入 `SLEEP(5)` 后响应延时约 5s，基线请求 <50ms，证明 SQL 可被注入并执行。
（或：报错/联合查询返回 `database()`=`appdb`、`user()`=`appuser@localhost`，证明可只读窃取库元数据，未执行任何写操作。）

---

**纯源码场景（无测试地址 / 未授权发包 / 目标不可达）——按此填，不要伪造请求/响应包**：

```markdown
**结论**：仅源码确认，未运行时验证。
**未验证原因**：<未提供测试地址 / 不在授权范围 / 目标不可达 / 需特定部署环境（如请求走私、容器逃逸）>。

**源码层证据（替代运行时报文）**：
- 完整数据流/语义链：<DATAFLOW 写 source → path → sink；05/09 写主体/租户 → 资源/操作 → 前置状态 → 转换/副作用及相关 `文件:行`>。
- 可控性/主体论证：<为何 source 外部可控，或为何该主体能触达目标资源/操作>。
- 净化/强制点缺失论证：<无有效净化/鉴权/状态条件/交易绑定/原子幂等，或现有控制可绕过的依据>。
- 可达性论证：<入口路由 + 鉴权前置条件，为何攻击者可触达该 sink>。

**理论 PoC（仅供部署后复现，标注未实测）**：
<给出预期请求形态与预期响应特征，明确标注"未实际发送，待授权环境验证">。
```

> 区分两种"未运行时"状态，不要混用：
> - **仅源码确认**：源码已能定性(数据流闭合)，只是没发包——用上面的模板，给足源码证据。
> - **源码无法判定，需运行时验证**：源码层根本无法定性(如请求走私、解析差异、依赖运行时配置)——结论写"源码无法判定，需运行时验证"，并说明缺哪一环、需要什么环境才能确认；不要写成"仅源码确认"(那会暗示已定性)。

#### 5. 修复建议
- **代码级**：将 `${keyword}` 改为 `#{keyword}`（参数化）；对 `ORDER BY` 这类无法参数化的，使用**白名单**映射列名。
- **示例**：
```xml
<!-- 白名单方式 -->
ORDER BY
<choose>
  <when test="sort == 'name'">name</when>
  <otherwise>id</otherwise>
</choose>
```
- **配置/纵深**：最小权限数据库账号；WAF；统一输入校验。

#### 6. 利用链 / 组合利用（按需）
<若为简单单点漏洞，写"不适用（单点直接利用）"。>
<若为组合/复杂利用，给出完整步骤：>
1. 通过 SQLi 报错注入获取 `users` 表管理员 hash；
2. 离线破解 / 撞库得到口令；
3. 登录后台 `/admin`；
4. 后台文件上传点上传 webshell（见 UPLOAD-002）→ RCE。

#### 参考
- CWE-89, OWASP A03:2021-Injection
- <相关 CVE（如适用）>
```

---

## 编号前缀建议
| 类别 | 前缀 |
|------|------|
| SQL 注入 | SQLI |
| 命令注入 | CMDI |
| 表达式注入 | EXPR |
| LDAP/XPath 注入 | LDAPI / XPATHI |
| NoSQL/Redis/ES/JNDI/SSTI/脚本注入 | NOSQLI / REDISI / ESI / JNDI / SSTI / SCRIPT |
| 认证授权 | AUTH / AUTHZ |
| 硬编码凭证 | SECRET |
| JWT | JWT |
| 敏感数据/加密/TLS | SENS / CRYPTO / TLS |
| XSS | XSS |
| 路径遍历 | PATH |
| 文件上传 | UPLOAD |
| 反序列化 | DESER |
| SSRF | SSRF |
| XXE | XXE |
| 业务逻辑/支付 | LOGIC / PAY |
| 依赖 CVE/供应链 | DEP / SUPPLY |
| API 对象/字段授权 | BOLA / BOPLA |
| Mass Assignment | MASS |
| 资源消耗/限流 | RATE / DOS |
| 第三方 API/Webhook | WEBHOOK / 3PAPI |
| 安全配置/部署基线 | CONFIG |
