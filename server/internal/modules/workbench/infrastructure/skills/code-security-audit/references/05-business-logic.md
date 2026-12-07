# 第五类：业务逻辑与架构（跨语言）

涵盖业务状态机与不变量、竞态/并发、不安全重定向、CSRF、异常/信息泄露、资源泄漏、支付/退款/异步回调。这类漏洞**靠语义而非模式**，语言无关，但并发原语与事务 API 按语言不同。

## 导航
- `5.0` 业务状态机与不变量；`5.1` 并发/幂等。
- `5.2`–`5.5` 重定向、CSRF、异常与资源泄漏。
- `5.6` 支付/退款/异步回调；`5.7` 跨入口与失败路径；`5.8` 审批/额度/时间语义。

---

## 5.0 先建立业务状态机与不变量

先按 `00-methodology.md` §1.3 为每个敏感业务聚合建立语义契约，再看具体漏洞。不要把"handler 有一个 if"当成业务安全结论。

### 最小审计产物
```
业务聚合: <订单/账户/退款/优惠券/密钥/...>
主体/租户: <谁能操作谁的对象，身份来源>
入口集合: <创建/更新/确认/取消/回调/管理端/MQ/定时任务/CLI>
权威字段: <owner/tenant/price/amount/status/currency 分别来自哪里>
合法转换: <before --event--> after>
不变量: <金额、次数、归属、累计值、唯一性、时间窗>
副作用: <入账/发货/积分/消息/通知/外部调用>
并发/幂等: <幂等键、唯一约束、原子更新、锁>
失败/补偿: <事务回滚、重试、DLQ、对账、人工补偿>
```

### 审计顺序
1. 从状态枚举、实体、数据库约束和业务错误码恢复"声明的状态机"。
2. 枚举能修改同一聚合的所有入口（管理接口、批量导入、MQ 消费者、定时任务、CLI、第三方回调）。
3. 对每个入口比较字段可信源、前置条件、状态转换和副作用；找只在某一路径存在的校验。
4. 检查重复、并发、乱序、超时、异常和补偿路径，确认不变量在非正常路径下仍成立。

---

## 5.1 竞态条件 / 并发安全

### 典型场景
- **TOCTOU**：先查后用非原子（查余额→扣款、查库存→下单、检查唯一→插入）。
- 重复提交/并发绕过限额：优惠券多领、余额超额扣减、秒杀超卖、积分重复。
- 共享可变状态：全局/单例的实例字段被并发写。

### 按语言并发原语
| 语言 | 锁/原子/事务 | 注意 |
|------|--------------|------|
| Go | `sync.Mutex`/`atomic`/`chan`/`context`；`race detector` | goroutine 共享变量竞态最高频，用 `go test -race` |
| Python | GIL 不等于线程安全；`threading.Lock`/`multiprocessing`/asyncio | 多进程/异步下共享状态 |
| PHP | 通常无共享内存（每请求独立），靠 DB 锁/Redis 锁 | APCu/共享内存扩展例外 |
| .NET | `lock`/`Interlocked`/`SemaphoreSlim`；EF 事务 | 静态字段并发 |
| C/C++ | `std::mutex`/`atomic`/pthread；数据竞争=UB | 无锁代码、内存序错误（见 07 竞态） |
| Rust | 借用检查 + `Mutex`/`RwLock`/`Atomic`；`Send/Sync` | 编译期防大部分数据竞争，但逻辑竞态仍在 |

### 审计要点
- 关键资源更新是否用**数据库原子操作**（`UPDATE ... SET balance=balance-? WHERE balance>=?` 判影响行数）、乐观锁（version）、悲观锁（`FOR UPDATE`）、唯一约束或分布式锁。
- 仅 `if(查询值满足){再update}` = 高度可疑竞态。
- 事务注解/`BEGIN` 不等于防并发；隔离级别与锁要看清。
- 锁的 key 和作用域是否与业务不变量一致；本地锁挡不住多实例部署。
- 幂等键绑定**主体+操作+资源+请求语义**，原子落库且合理生命周期。
- 外部支付/库存调用与本地事务先后：远端成功本地回滚或本地提交消息发送失败时是否有 outbox/补偿/对账。
- 重试是否重复执行非幂等副作用。

### 判定步骤
1. 写出被保护不变量（`balance>=0`、`redeemedCount<=1`、`paidOrder 只触发一次发货`）。
2. 标出读状态、判断、写状态和副作用位置及事务边界。
3. 构造两个并发/重复事件的交错顺序，判断能否同时通过旧状态检查。
4. 确认条件更新影响行数、唯一索引、version 或去重记录真正决定成功；仅记日志或捕获重复键后继续不算防护。

---

## 5.2 不安全的重定向与转发（Open Redirect）

### Source
`url`/`redirect`/`returnUrl`/`next`/`target`/`callback` 参数。

### Sink（按语言）
- PHP `header("Location: ".$user)`；Python `redirect(user)`(Flask/Django)；Go `http.Redirect(w,r,user,...)`；.NET `Response.Redirect(user)`/`return Redirect(user)`；各框架 `RedirectView`。

### 审计要点
- 跳转目标是否用户可控；是否校验同域/白名单。
- `//evil.com`、`https:evil.com`、`\/\/`、`@` 绕过、CRLF 注入。
- OAuth `redirect_uri`、登录后 `returnUrl` 重点看。
```
grep -nE 'Location:|redirect\(|Redirect\(|sendRedirect|RedirectView|returnUrl|return_url|callback|next='
```
修复：跳转目标白名单或仅允许相对路径（以 `/` 开头且非 `//`）；OAuth `redirect_uri` 精确匹配；过滤 CRLF。

---

## 5.3 CSRF 缺失

### 审计要点
- 状态变更的 `POST/PUT/DELETE` 接口且**无 CSRF token / 无 SameSite Cookie / 仅靠 Cookie 鉴权**。
- 框架 CSRF 是否被关闭：Django `@csrf_exempt`、Laravel `VerifyCsrfToken` except、.NET 缺 `[ValidateAntiForgeryToken]`、Go 未用 CSRF 中间件。
- 纯 Token/JWT 无状态 API（不依赖 Cookie 自动携带）通常不受 CSRF 影响。
- 敏感操作是否需二次校验/验证码。
```
grep -nE 'csrf|Csrf|CSRF|csrf_exempt|ValidateAntiForgery|SameSite|VerifyCsrfToken'
```
判定：**Cookie-Session 鉴权 + 状态变更接口 + 无 CSRF token** = 漏洞；**Authorization 头/JWT 鉴权** = 通常不受影响；支付/Webhook 服务到服务回调应从浏览器 CSRF 豁免，但须以协议验签、交易绑定、防重放替代。

---

## 5.4 异常处理不当（堆栈/信息泄露）

### 审计要点
- 异常堆栈、SQL 错误、内部路径返回客户端：PHP `display_errors=On`、Python Flask/Django `DEBUG=True`、.NET `customErrors=Off`/开发异常页、Go 直接返回 `err.Error()`。
- 调试接口/详细错误码泄露物理路径、框架版本、SQL、内部 IP、用户枚举（"用户不存在/密码错误"区分）。
```
grep -nE 'printStackTrace|getMessage|display_errors|DEBUG\s*=\s*True|customErrors|StackTrace|err\.Error\(\)|traceback|panic\('
```
修复：全局异常处理返回统一脱敏错误码，详情仅记日志；关闭生产调试/堆栈；登录错误统一提示防枚举。

---

## 5.5 资源泄漏（未关闭流/连接）

- 文件/连接/语句/socket 未在 `defer`(Go)/`using`(.NET)/`with`(Python)/RAII(C++/Rust)/`finally` 关闭。
- 线程池/连接池泄漏；异常路径下泄漏。
- 后果：句柄耗尽、连接池打满 → DoS。
- C/C++ 侧：`malloc` 未 `free`、`fopen` 未 `fclose`（内存泄漏也见 07）。
```
grep -nE 'fopen|open\(|Open\(|connect|getConnection|defer |using |with |malloc|new '
```

---

## 5.6 支付、退款与异步回调（重点）

支付安全不是"调用了验签 SDK"这一项检查，而是同时闭合**消息真实性、交易绑定、金额不变量、状态机、幂等原子性和失败恢复**。前端同步跳转结果只能展示，不能作为入账/发货/开通权益的权威依据。

### 5.6.1 订单与金额语义
- 单价、优惠、运费、税费、应付金额必须从服务端权威数据重算；客户端只提交商品标识和数量。
- 明确金额单位精度：优先最小货币单位整数或限定 scale 的 decimal；禁止 float、字符串宽松转换、负数/零金额、整数溢出。
- 校验 `回调金额 == 本地待支付金额`，同时匹配币种、商户、渠道、订单和支付阶段。
- 处理部分支付、拆单/合单、预授权/扣款、优惠抵扣的累计关系。

### 5.6.2 回调真实性与签名语义
1. **验签对象正确**：对原始请求字节或规定字段验签；不要先反序列化再重排/重编码后验签。
2. **算法与密钥可信**：算法、证书序列号、`kid`、公钥地址不能由回调任意选择；HMAC 用常量时间比较。
3. **结果被强制使用**：验签 false/异常/取不到密钥/解析失败必须 fail closed，副作用发生在验签成功之后。
4. **密钥方向正确**：用平台公钥验平台签名或按协议用 webhook secret；不误用商户私钥/测试密钥。
5. **来源 IP 仅作纵深防护**：不能替代密码学验签。

### 5.6.3 交易绑定与字段一致性
验签通过只证明"消息来自持密钥方"，不证明对应当前订单。至少绑定核对：商户/应用、本地支付单、渠道交易号（唯一不可换绑）、金额/币种、事件类型/状态、时间与环境。不要把回调中的 `userId/tenantId/price/orderStatus/role` 直接写入业务对象。

### 5.6.4 状态机、幂等与原子性
- 为支付、退款、撤销、拒付写出合法状态转换；不允许回调把已退款/已关闭订单重置为已支付。
- 用条件更新决定转换（`UPDATE ... WHERE id=? AND status='PENDING'` 判影响行数）；"先查后改"不足以防并发。
- 去重键优先用平台 `eventId`，对 `(provider,merchantId,eventId)` 建唯一约束；内存/缓存记一次不适用多实例。
- 状态变更、去重记录和关键副作用同一事务；跨系统副作用用 outbox/幂等消费者/对账。
- 已处理重复回调可返回成功 ACK，但不再次入账/发货/发券。

### 5.6.5 退款、撤销、拒付不变量
- 累计退款 `0 <= refundedTotal + currentRefund <= paidAmount`，匹配币种/支付单/商户/原交易号。
- 退款请求号唯一且绑定语义；同一幂等键携带不同金额/订单应拒绝。
- 退款目标账户从原交易取得，不能客户端切换；退款/撤销/拒付/人工补单权限分别校验。

### 5.6.6 ACK、重试、乱序与对账
- 只在验签、绑定、去重、本地持久化成功后返回成功 ACK。
- 失败返回可触发重试的响应，但本地处理幂等；异常不能被捕获后仍返回 success。
- 乱序事件不能只按到达顺序覆盖状态；用合法转换、事件时间/版本和主动查单确认。
- 主动查单调用服务端配置的固定平台端点+商户凭据+TLS 校验；结果仍绑定本地字段。

### 5.6.7 审计动作与判定
```
grep -nE 'notify|callback|webhook|payment|pay|refund|capture|chargeback|reconcile'
grep -nE 'verifySign|checkSign|rsaCheck|Hmac|Signature|certificate|serial|kid|rawBody|hash_equals|hmac\.Equal|FixedTimeEquals'
grep -nE 'totalAmount|totalFee|price|amount|currency|merchantId|out_trade_no|transactionId|eventId'
grep -nE 'update.*status|compareAndSet|version|unique|duplicate|idempot|outbox|ack'
```
沿"回调入口 → 原始报文读取 → 验签 → 交易绑定 → 条件状态更新/去重 → 副作用 → ACK"追踪。不能单独作为安全结论：仅看到 `verifySign()` 未确认输入/密钥/返回值/失败分支；仅验签未核对商户/订单/金额/币种/状态；仅 IP/Referer/UA；仅 `if(status==PAID)return` 但检查与副作用不原子；仅事务注解但外部调用/消息不在同一事务语义。

> 注意各语言常量时间比较：PHP `hash_equals`、Python `hmac.compare_digest`、Go `hmac.Equal`/`subtle.ConstantTimeCompare`、.NET `CryptographicOperations.FixedTimeEquals`；用 `==` 比签名有时序侧信道风险。

---

## 5.7 跨接口组合、异步任务与失败路径

同一业务能力常同时存在用户 API、管理 API、批量导入、MQ 消费、定时补偿、CLI 和内部 RPC。单入口安全不代表业务安全。

### 高频语义缺陷
- 创建接口校验 owner/tenant/amount，更新/批量/管理/重试入口直接复用实体写库绕过原校验。
- 多步流程只靠前端顺序，后端允许直接调用确认/完成步骤。
- API v1/v2、REST/GraphQL、同步/异步入口用不同服务，权限或状态机不一致。
- 异常被吞后仍返回成功；事务回滚但 MQ/邮件/第三方已发生；补偿任务重复执行副作用。
- 缓存/副本旧状态被用作权限/额度判断。

### 审计动作
1. 以聚合 ID 搜所有读写点，把 handler、service、mapper、listener、job、RPC、管理工具放到同一入口表。
2. 找权威强制点；规则只散落在 handler 时逐个比较其他入口是否漏掉；优先领域服务/数据库约束统一收口。
3. 对正常、重复、并发、乱序、超时、取消、异常、重试、补偿分别推演状态与副作用。
4. 检查每个失败分支返回值、事务状态、消息 ACK 和重试行为。

---

## 5.8 审批、额度、时间与职责分离

### 审批语义
- maker/checker、申请/审批必须限制同一主体自审自批或代理绕过；"审批人不能是申请人"等关系约束。
- 审批对象绑定提交时快照/版本；审批后再改金额/账户/权限须重新审批。
- 驳回、撤回、过期、重新提交、管理员补单不能跳过原始校验。

### 额度与计数语义
- 明确额度维度（用户/账户/设备/租户/收款方/渠道/时间窗/全局）；只限单请求金额挡不住拆单和多渠道累计。
- 多币种额度先换算统一基准并固定精度；并发累计用原子条件更新。
- 次数/库存/名额/一次性 token 成功消费时原子失效；异常回滚不能恢复成可重复使用。

### 时间语义
- 客户端时间不能决定优惠有效期、支付成功或审批顺序。
- 明确时区、边界包含关系、时钟漂移、过期后重试。
- 延迟 MQ/定时补偿/回调重试按"事件时间+当前合法状态+版本"判断。

---

## 通用输出
业务逻辑漏洞除业务前提、攻击者目标和绕过步骤外，写清：涉及的主体/租户、业务聚合和全部相关入口；声明的前置条件、合法转换与被破坏的不变量；权威字段来源，哪些被错误信任或错序覆盖；并发/幂等/事务/唯一约束及副作用边界；异常/重试/补偿/ACK 如何放大影响。验证常需多步交互，优先本地/隔离沙箱；生产支付/退款/发货不发伪造回调、不执行真实交易，仅保留源码证据并按 `08` 标注验证限制。
