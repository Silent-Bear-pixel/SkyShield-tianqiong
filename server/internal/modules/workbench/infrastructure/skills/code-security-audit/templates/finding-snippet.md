# 单条漏洞条目模板 (Finding Snippet)

每个漏洞条目复制以下结构。**7 个必备字段一个都不能少**；不适用的字段写"不适用"并说明原因，绝不留空或编造。内存安全类（07）额外必填"内存生命周期证据"。

> **格式与 `java-security-audit` 保持一致**：本结构与 java-security-audit 的 `finding-snippet.md` 同源——同样的字段编号（1 名称 / 2 产生原因·代码位置 / 3 PoC / 4 测试环境验证结果 / 5 修复建议 / 6 利用链 + 顶部信息表）、同样的验证结论枚举与编号前缀。多语言场景只是**新增"语言"行**并按需启用"内存生命周期证据"子表；Java 漏洞用此模板产出的条目与直接用 java-security-audit 产出的条目在版式上一致。

---

```markdown
### [漏洞编号] 漏洞名称

> 例：### [SQLI-001] 用户查询接口 SQL 注入（Python f-string 拼接）
> 例：### [MEM-001] 协议解析越界写（C，memcpy 长度可控）

| 项 | 内容 |
|----|------|
| 漏洞编号 | SQLI-001 |
| 语言 | Python / PHP / C / C++ / C#(.NET) / Go / Rust |
| 漏洞类别 | 第一类 注入 / SQL 注入 |
| 严重等级 | 高危 |
| CWE | CWE-89 |
| 验证结论 | 已验证可利用 / 部分确认 / 仅源码确认 / 源码无法判定需运行时 / 无法复现(疑似误报) |

#### 1. 漏洞名称
<简明名称，含语言 + 类型 + 位置/接口。>

#### 2. 产生原因 / 代码位置
**根因**：<为什么会有这个漏洞，语言/框架/写法层面的原因。>

**代码位置**：
- 入口 (Source)：`app/views.py:42` — `request.args.get('keyword')`
- 汇聚 (Sink)：`app/dao.py:18` — `cursor.execute("... ORDER BY %s" % keyword)`

**数据流 (source→sink)**：
```
keyword (request.args, views.py:42)
  → service.search(keyword) (service.py:30)
  → dao.search(keyword) (dao.py:12)
  → cursor.execute("... ORDER BY %s" % keyword) (dao.py:18)  ← 字符串拼接，无参数化
```

**内存生命周期证据（第七类/内存安全/FFI 必填，其他写"不适用"）**：

| 项 | 结论 |
|----|------|
| 分配点 | `<文件:行> malloc/栈帧/构造，大小来源>` |
| 使用点 | `<文件:行> 读/写/解引用，索引或长度来源>` |
| 释放点 | `<文件:行> free/析构/作用域结束；是否 UAF/double-free>` |
| 长度/边界来源 | <常量 / 外部可控 / 整数运算(是否溢出)> |
| 破坏类型与后果 | <溢出/UAF/OOB 读写/整数溢出/格式串/竞态；DoS/信息泄露/内存写/执行流劫持> |
| 编译加固状态 | <栈保护/FORTIFY/PIE/RELRO/ASan 是否启用，影响可利用性> |

**业务/API 语义证据（第五类、第九类及支付/回调类必填）**：

| 项 | 结论 |
|----|------|
| 主体/租户 → 资源/操作 | <谁以何种身份对哪个对象/字段执行什么操作> |
| 权威字段来源 | <金额、owner、tenant、status、currency 等来自客户端/本地数据库/第三方> |
| 前置条件与状态转换 | `<before --event--> after`；<是否可跳步、回退、乱序> |
| 被破坏的不变量 | <金额/币种/累计退款/库存/次数/归属/唯一性> |
| 副作用与事务边界 | <入账、发货、发券、消息、外部调用；何时提交/ACK> |
| 幂等/并发/失败补偿 | <幂等键绑定、唯一约束、条件更新、重试、对账或补偿> |

> 非第五类/第九类/第七类发现对应表格逐项写"不适用"。不得用"接口有鉴权""已调用验签函数""用了智能指针"等笼统描述替代上述证据。

**关键代码**：
```python
# views.py:42
@app.route("/search")
def search():
    keyword = request.args.get("keyword")
    return jsonify(dao.search(keyword))
```
```python
# dao.py:18
cursor.execute("SELECT * FROM users ORDER BY %s" % keyword)  # 字符串拼接
```

**现有防护 / 绕过分析**：
- 现有防护：<列出过滤/白名单/编码/参数化/鉴权/限流/类型保证/编译加固位置；没有则写"未发现有效防护">。
- 绕过结论：<有效防护 / 可绕过 / 防护不足 / 待运行时验证>。
- 分析依据：<上下文是否匹配、正则是否锚定、是否二次解码/路径规范化/整数溢出/编码大小写等绕过面；语言默认防护是否覆盖>。

#### 3. 漏洞 PoC
**HTTP 原始请求报文（Web 类）**：
```
GET /search?keyword=id,(SELECT(SLEEP(5))) HTTP/1.1
Host: target.example.com

```
**curl 命令**：
```bash
curl -i -s -G 'http://target.example.com/search' \
  --data-urlencode 'keyword=id,(SELECT(SLEEP(5)))'
```
> 本地程序/内存类 PoC 给触发输入（十六进制/base64）与运行命令，例如：
> `printf '\x41\x41...(2048 bytes)' | ./parser`（在隔离环境）。

#### 4. 测试环境验证结果
**结论**：<已验证可利用 / …>

**认证凭据 / 测试身份（如适用）**：
| 标识 | 角色/权限 | 资源归属/样例资源 ID | 凭据类型 | 报文占位 |
|------|-----------|----------------------|----------|----------|
| User A | <攻击者身份> | <A 资源> | <Cookie/Bearer/API Key> | `<USER_A_TOKEN_REDACTED>` |
| User B | <资源所有者> | <B 资源> | <Cookie/Bearer/API Key> | `<USER_B_TOKEN_REDACTED>` |

> 非认证/越权类漏洞写"不适用"。禁止写入完整 Cookie/Token/API Key/密码/验证码；保留凭据头/参数名/身份占位符，不整行删除。

**发出的 HTTP 请求包 / 本地运行输入**：
```http
GET /search?keyword=id%2C(SELECT(SLEEP(5))) HTTP/1.1
Host: target.example.com
Authorization: Bearer <USER_A_TOKEN_REDACTED>

```

**返回包 / 运行输出 / 崩溃证据**：
```http
HTTP/1.1 200 OK
X-Response-Time: 5021ms

[{"id":1,"name":"alice"}]
```
> 内存类示例（隔离环境）：
> ```
> AddressSanitizer: heap-buffer-overflow on address 0x... WRITE of size 2048
>   #0 0x... in parse_packet parser.c:88
> ```
**判定依据**：<注入 SLEEP(5) 后响应延时约 5s，基线 <50ms> / <ASan 报告 parser.c:88 越界写，长度来自报文 len 字段可控> / <gdb 中 RIP 被 0x4141414141414141 覆盖，证明可控>。

---

**纯源码场景（无测试地址 / 未授权发包运行 / 目标不可达）——按此填，不要伪造请求/响应/崩溃**：

```markdown
**结论**：仅源码确认，未运行时验证。
**未验证原因**：<未提供测试地址/可运行环境 / 不在授权范围 / 目标不可达 / 需特定部署或编译环境>。

**源码层证据（替代运行时报文）**：
- 完整数据流/语义/内存链：<DATAFLOW 写 source→path→sink；05/09 写主体→资源→操作→状态→副作用；07 写分配→使用→释放→长度来源 及 `文件:行`>。
- 可控性/主体论证：<为何 source 外部可控，或该主体能触达目标资源/操作，或外部数据能影响内存破坏结果>。
- 净化/强制点缺失论证：<无有效净化/鉴权/边界检查/类型保证，或现有控制可绕过的依据>。
- 可达性论证：<入口路由 + 鉴权前置条件 + 运行时/编译前提>。

**理论 PoC（仅供部署后复现，标注未实测）**：
<给出预期请求/输入形态与预期响应/崩溃特征，明确标注"未实际发送/运行，待授权环境验证">。
```

> 区分两种"未运行时"状态：
> - **仅源码确认**：源码已能定性（链路闭合），只是没发包/没运行——给足源码证据。
> - **源码无法判定，需运行时验证**：源码层无法定性（如请求走私、解析差异、依赖运行时配置/编译选项、内存可控性需调试确认）——结论写"源码无法判定，需运行时验证"，说明缺哪一环、需要什么环境。

#### 5. 修复建议
- **代码级**：<将 `%` 拼接改为参数化 `cursor.execute("... ORDER BY %s", (col,))`；ORDER BY 用白名单映射列名>。
- **配置/纵深**：<最小权限数据库账号；WAF；统一输入校验>。
- **语言特性**：<如 C：改用 `snprintf` 正确传 size / `std::vector`；Rust：`checked_add` + 最小化 unsafe；PHP：`unserialize($x,['allowed_classes'=>false])`；Python：`yaml.safe_load`>。

#### 6. 利用链 / 组合利用（按需）
<单点漏洞写"不适用（单点直接利用）"。组合利用给完整步骤，如：文件上传伪造 phar 图片(UPLOAD-001) → 文件操作 sink 触发 phar 反序列化 POP 链(DESER-002) → RCE。>

#### 参考
- CWE-89, OWASP A03:2021-Injection
- <相关 CVE / RUSTSEC（如适用）>
```

---

## 编号前缀建议
| 类别 | 前缀 |
|------|------|
| SQL 注入 | SQLI |
| 命令注入 | CMDI |
| 代码执行/eval | RCE / CODE |
| 表达式注入(SpEL/OGNL/EL) | EXPR |
| 模板注入(SSTI) | SSTI |
| LDAP/XPath/NoSQL 注入 | LDAPI / XPATHI / NOSQLI |
| JNDI/脚本引擎注入 | JNDI / SCRIPT |
| 认证/授权 | AUTH / AUTHZ |
| 硬编码凭证 | SECRET |
| JWT | JWT |
| 敏感数据/加密/TLS | SENS / CRYPTO / TLS |
| XSS | XSS |
| 路径遍历 / LFI/RFI | PATH / LFI / RFI |
| 文件上传 | UPLOAD |
| 反序列化 / POP 链 | DESER / POP |
| SSRF | SSRF |
| XXE | XXE |
| CRLF/Header 注入 | CRLF |
| **内存安全（溢出/UAF/OOB/整数/格式串/竞态）** | **MEM / OOB / UAF / INTOF / FMTSTR / RACE** |
| 业务逻辑/支付 | LOGIC / PAY |
| 依赖 CVE/供应链 | DEP / SUPPLY |
| API 对象/字段/功能授权 | BOLA / BOPLA / BFLA |
| Mass Assignment | MASS |
| 资源消耗/限流 | RATE / DOS |
| 第三方 API/Webhook | WEBHOOK / 3PAPI |
| 安全配置/部署基线 | CONFIG |
