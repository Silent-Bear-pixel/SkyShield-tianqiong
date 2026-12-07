# 第五类：业务逻辑与架构

涵盖竞态/并发、不安全重定向与转发、CSRF 缺失、异常处理不当（堆栈泄露）、资源泄漏、支付/回调逻辑漏洞。这类漏洞**靠语义而非模式**，需结合业务理解，工具正则只能辅助定位。

## 导航

- `5.0` 业务状态机与不变量；`5.1` 并发/幂等。
- `5.2`–`5.5` 重定向、CSRF、异常与资源泄漏。
- `5.6` 支付/退款/异步回调；`5.7` 跨入口与失败路径；`5.8` 审批/额度/时间语义。

---

## 5.0 先建立业务状态机与不变量

先按 `00-methodology.md` §1.3 为每个敏感业务聚合建立语义契约，再看具体漏洞。不要把“Controller 有一个 if”当成业务安全结论。

### 最小审计产物

```
业务聚合: <订单/账户/退款/优惠券/密钥/...>
主体/租户: <谁能操作谁的对象，身份来源>
入口集合: <创建/更新/确认/取消/回调/管理端/MQ/定时任务>
权威字段: <owner/tenant/price/amount/status/currency 等分别来自哪里>
合法转换: <before --event--> after>
不变量: <金额、次数、归属、累计值、唯一性、时间窗>
副作用: <入账/发货/积分/消息/通知/外部调用>
并发/幂等: <幂等键、唯一约束、原子更新、锁>
失败/补偿: <事务回滚、重试、DLQ、对账、人工补偿>
```

### 审计顺序

1. 从状态枚举、订单/账户实体、数据库约束和业务错误码恢复“声明的状态机”。
2. 枚举能修改同一聚合的所有入口，包含内部管理接口、批量导入、MQ 消费者、定时任务和第三方回调。
3. 对每个入口比较字段可信源、前置条件、状态转换和副作用；找只在某一路径存在的校验。
4. 再检查重复、并发、乱序、超时、异常和补偿路径，确认不变量在非正常路径下仍成立。

---

## 5.1 竞态条件 / 并发安全

### 典型场景
- **TOCTOU**：先查（check）后用（use）之间状态可变。如"查余额→扣款"、"查库存→下单"、"检查唯一→插入"非原子。
- 重复提交 / 并发请求绕过限额：优惠券多次领取、余额可超额扣减、秒杀超卖、积分/签到重复。
- 共享可变状态：Controller/Service 单例中的实例字段被并发写；`SimpleDateFormat`、非线程安全集合作为成员变量。

### 审计要点
- 关键资源更新是否用**数据库原子操作**（`UPDATE ... SET balance=balance-? WHERE balance>=?` 并判断影响行数）、乐观锁（version）、悲观锁（`SELECT ... FOR UPDATE`）、唯一约束或分布式锁（Redis/Redisson）。
- 仅用 `if(查询值满足) { 再update }` 的代码 = 高度可疑竞态。
- `@Transactional` 不等于防并发；隔离级别与锁要看清。
- 单例 Bean 的可变成员字段。
- 锁的 key 和作用域是否与业务不变量一致：只按 `userId` 加锁可能挡不住同一订单从不同用户/服务入口并发处理；本地 JVM 锁挡不住多实例部署。
- 幂等键是否绑定**主体 + 操作 + 资源 + 请求语义**，是否原子落库并设置合理生命周期；只在 Redis 做 `get` 后 `set` 仍有竞态。
- 外部支付/库存调用与本地事务的先后关系：远端成功、本地回滚或本地提交、消息发送失败时是否有 outbox/补偿/对账。
- 重试是否会重复执行非幂等副作用，如重复入账、发券、发货、发短信或发布相同 MQ 事件。

### 判定步骤
1. 写出被保护的不变量，如 `availableBalance >= 0`、`redeemedCount <= 1`、`paidOrder 只触发一次发货`。
2. 标出读状态、判断、写状态和副作用的具体位置及事务边界。
3. 构造两个并发/重复事件的交错顺序，判断两条路径能否同时通过旧状态检查。
4. 确认数据库条件更新影响行数、唯一索引、version 或去重记录是否真正决定成功；仅记录日志或捕获重复键后继续执行不算防护。

### 正则
```
synchronized|ReentrantLock|@Transactional|FOR UPDATE|setnx|tryLock|version
SimpleDateFormat                  // 作为字段时非线程安全
balance|stock|amount|count|库存|余额|积分
```

### 修复
- 用原子 SQL / 乐观锁 version / 唯一约束 / 分布式锁。
- 校验 `update` 影响行数，幂等设计（防重 token、唯一订单号）。

---

## 5.2 不安全的重定向与转发（Open Redirect / 内部转发）

### Source
`url` / `redirect` / `returnUrl` / `next` / `target` / `callback` 等参数。

### Sink
| Sink | 风险 |
|------|------|
| `return "redirect:" + userInput`（Spring） | 开放重定向 |
| `response.sendRedirect(userInput)` | 开放重定向 |
| `new RedirectView(userInput)` / `ModelAndView("redirect:"+u)` | 开放重定向 |
| `request.getRequestDispatcher(userInput).forward()` | 内部转发，可能绕权限/读敏感页 |
| OAuth/SSO `redirect_uri` 未白名单 | 凭证/code 劫持 |

### 审计要点
- 跳转目标是否用户可控；是否校验同域/白名单。
- `//evil.com`、`https:evil.com`、`\/\/`、`@` 绕过、CRLF 注入（`%0d%0a`）导致响应拆分。
- OAuth `redirect_uri`、登录后 `returnUrl` 重点看。

### 正则
```
sendRedirect\(.*(param|request|url|return|next|target)
redirect:.*\+|"redirect:"\s*\+
RedirectView\(.*(param|url)
getRequestDispatcher\(.*(param|request)
redirect_uri|returnUrl|callback
```

### 误报排除
- 跳转目标为固定值/枚举映射；已校验同域或白名单前缀（且能防 `//`、`@` 绕过）。

### 修复
- 跳转目标白名单或仅允许相对路径（校验以 `/` 开头且非 `//`）。
- OAuth `redirect_uri` 精确匹配注册值。
- 过滤 CRLF。

---

## 5.3 CSRF 缺失

### 审计要点
- 是否存在改变状态的 `POST/PUT/DELETE` 接口且**无 CSRF token / 无 SameSite Cookie / 仅靠 Cookie 鉴权**。
- Spring Security 是否 `csrf().disable()`（纯 Token/JWT 的无状态 API 关闭可接受，但若用 Cookie-Session 则危险）。
- 是否检查 `Referer`/`Origin`（弱防护）。
- 敏感操作（改密码、转账、绑定）是否需二次校验/验证码。

### 正则
```
csrf\(\)\.disable\(\)|CsrfFilter|@EnableWebSecurity
SameSite|setSameSite
@PostMapping|@PutMapping|@DeleteMapping
```

### 判定
- **Cookie-Session 鉴权 + 状态变更接口 + 无 CSRF token** = 漏洞。
- **Authorization 头/JWT 鉴权（不依赖 Cookie 自动携带）** = 通常不受 CSRF 影响。
- 支付/Webhook 等服务到服务回调通常应从浏览器 CSRF 防护中豁免；只要不依赖浏览器 Cookie，这个豁免本身不是漏洞，但必须以协议验签、交易/事件绑定和防重放替代浏览器 CSRF 信任。

### 修复
- 开启 CSRF token（同步器模式）；Cookie 设 `SameSite=Lax/Strict`、`HttpOnly`、`Secure`。
- 敏感操作二次认证。

---

## 5.4 异常处理不当（堆栈/信息泄露）

### 审计要点
- 异常堆栈、SQL 错误、内部路径直接返回给客户端：`printStackTrace()`、`e.getMessage()` 写入响应、未配置全局异常处理。
- `server.error.include-stacktrace=always`、Spring 默认 Whitelabel 错误页暴露。
- 调试接口：`/actuator/*`（env/heapdump/mappings）、Swagger、`debug=true`、详细错误码。
- 泄露：物理路径、框架版本、SQL、内部 IP、用户枚举（登录"用户不存在/密码错误"区分）。

### 正则
```
printStackTrace\(\)
\.getMessage\(\).{0,40}(write|print|return|body)
include-stacktrace\s*=\s*always
/actuator|management\.endpoints
@ExceptionHandler|@ControllerAdvice          // 反查是否存在（缺失才是问题）
```

### 修复
- 全局异常处理（`@ControllerAdvice`），对外返回统一脱敏错误码，详情仅记日志。
- 关闭生产堆栈输出；保护/关闭 actuator、Swagger。
- 登录错误统一提示，防用户枚举。

---

## 5.5 资源泄漏（未关闭流/连接）

### 审计要点
- `InputStream`/`OutputStream`/`Reader`/`Writer`/`Connection`/`Statement`/`ResultSet`/`Socket` 未在 finally 或 try-with-resources 关闭。
- 线程池/连接池泄漏、`ExecutorService` 未 shutdown。
- 异常路径下泄漏（在 `close` 前抛异常）。
- 后果：句柄耗尽、连接池打满 → DoS。

### 正则
```
new FileInputStream|new FileOutputStream|getConnection\(|createStatement|prepareStatement
new Socket|new ServerSocket
```
策略：定位资源创建点 → 检查是否 try-with-resources 或 finally close。

### 修复
- 一律用 try-with-resources。
- 池化资源用完归还；连接/语句/结果集成对关闭。

---

## 5.6 支付、退款与异步回调（重点）

支付安全不是“调用了验签 SDK”这一项检查，而是同时闭合**消息真实性、交易绑定、金额不变量、状态机、幂等原子性和失败恢复**。前端同步跳转结果只能用于展示，不能作为入账、发货或开通权益的权威依据。

### 5.6.1 订单与金额语义

- 商品单价、优惠资格、运费、税费、应付金额必须从服务端权威数据重算；客户端只提交商品/方案标识和允许的数量。
- 明确金额单位和精度：优先使用最小货币单位整数或限定 scale/rounding 的 `BigDecimal`；按币种规则规范化后比较数值（避免把 scale 差异误作金额差异）；禁止 `double/float`、字符串宽松转换、未限制小数位、负数、零金额和整数溢出。
- 校验的不只是 `amount > 0`，而是 `回调金额 == 本地该支付单待支付金额`，并同时匹配币种、商户、渠道、订单和支付阶段。
- 处理部分支付、拆单/合单、预授权/扣款、优惠抵扣时，写清累计关系，避免“单次金额合法但累计超额”。
- 订单号、支付单号、渠道交易号各自用途要明确；不能用可枚举业务订单号代替渠道侧唯一交易绑定。

### 5.6.2 回调真实性与签名语义

逐项确认：

1. **验签对象正确**：按支付平台协议对原始请求字节或规定的规范化字段验签；不要先反序列化再自行重排/重编码后验签。重复参数、空值、字符集、URL 编码和 JSON 序列化差异必须按官方规则处理。
2. **算法与密钥可信**：算法、证书序列号、`kid`、公钥地址不能由回调任意选择；只允许配置中的算法和已登记平台密钥/证书，支持受控轮换。HMAC 比较使用常量时间函数。
3. **结果被强制使用**：SDK 返回 `false`、抛异常、取不到密钥或解析失败时必须 fail closed，且任何状态更新/副作用都发生在验签成功之后。
4. **密钥方向正确**：使用支付平台公钥验证平台签名，或按协议使用 webhook secret；不能误用商户私钥、公钥混用、测试密钥或客户端传来的证书。
5. **来源 IP 仅作纵深防护**：IP 白名单不能替代密码学验签，且需考虑代理头伪造、平台出口变化与 IPv6。

### 5.6.3 交易绑定与字段一致性

验签通过只证明“消息来自持有密钥的一方”，不证明它对应当前订单。至少绑定并核对：

| 字段 | 语义要求 |
|------|----------|
| 商户/应用 | `merchantId/appId/subMerchantId` 与本地渠道配置、租户一致 |
| 本地支付单 | 商户订单号真实存在，且属于当前商户、渠道和环境 |
| 渠道交易 | `transactionId/eventId` 与本地支付单建立唯一、不可换绑关系 |
| 金额/币种 | 金额单位、精度和币种与本地待支付值一致 |
| 事件类型/状态 | 仅接受该入口允许的事件；`SUCCESS/PAID/CAPTURED` 等值按官方语义映射 |
| 时间与环境 | 测试/生产环境不可串用；时间戳在允许窗口内，必要时结合平台查询确认 |

不要直接把回调中的 `userId/tenantId/price/orderStatus/role` 写入业务对象；这些字段应从已绑定的本地支付单和租户上下文恢复。

### 5.6.4 状态机、幂等与原子性

- 为支付、退款、撤销、拒付分别写出合法状态转换。支付成功应从允许的待处理状态单调前进，不允许回调把已退款/已关闭订单重新置为已支付。
- 用条件更新决定转换是否成功，例如 `UPDATE pay_order SET status='PAID' ... WHERE id=? AND status='PENDING'`，并检查影响行数；“先查状态再 update”不足以防并发。
- 去重键优先使用平台 `eventId`，并对 `(provider, merchantId, eventId)` 或 `(merchantId, transactionId)` 建唯一约束。只在内存/缓存中记一次不适用于多实例和故障恢复。
- 订单状态变更、回调去重记录和关键本地副作用应处于同一事务；跨系统副作用使用 transactional outbox、幂等消费者或可对账补偿，不宣称分布式“恰好一次”。
- 已处理的重复回调可以返回成功 ACK，但不得再次入账、发货、发券、加积分或发送不可幂等消息。

### 5.6.5 退款、撤销与拒付不变量

- 累计退款金额必须满足 `0 <= refundedTotal + currentRefund <= captured/paidAmount`，并匹配币种、支付单、商户和原交易号。
- 退款请求号必须唯一且绑定请求语义；同一幂等键携带不同金额/订单时应拒绝，而不是复用旧结果。
- 退款目标账户/渠道从原支付交易取得，不能由客户端切换；退款、撤销、拒付和人工补单权限分别校验。
- 部分退款、并发退款和渠道异步结果必须以原子累计或条件更新收口，并通过对账修复未知状态。

### 5.6.6 ACK、重试、乱序与对账

- 只有在验签、绑定校验、去重和本地持久化成功后才返回平台规定的成功 ACK；提交前返回成功会导致通知丢失。
- 失败时返回可触发平台重试的规范响应，但本地处理必须幂等；异常不能被捕获后仍统一返回 success。
- 对支付成功、退款、撤销、拒付等可能乱序的事件，不能只按到达顺序覆盖状态；使用合法转换、平台事件时间/版本和主动查单确认。
- 主动查单必须调用服务端配置的固定平台端点并使用商户凭据/TLS 校验；查询结果仍要绑定本地商户、支付单、金额、币种和渠道交易号，不能把客户端提供的查询 URL 或返回对象直接设为权威状态。
- 必须识别主动查单、补偿任务、MQ 重投和人工补单入口，这些入口同样执行交易绑定和状态机规则。
- 定期对账应比较本地支付单、渠道交易和业务订单三方状态，差异进入可审计的补偿流程，不能静默强制改成“成功”。

### 5.6.7 审计动作与判定

```
grep -nE 'notify|callback|webhook|payment|pay|refund|capture|chargeback|reconcile|compensate'
grep -nE 'verifySign|checkSign|rsaCheck|signVerify|Hmac|Signature|certificate|serial|kid|rawBody'
grep -nE 'totalAmount|totalFee|price|amount|currency|merchantId|appId|out_trade_no|transactionId|eventId'
grep -nE '@Transactional|update.*status|compareAndSet|version|unique|duplicate|idempot|outbox|ack|success'
```

沿“回调入口 → 原始报文读取 → 验签 → 交易绑定 → 条件状态更新/去重 → 副作用 → ACK”完整追踪。以下不能单独作为安全结论：

- 仅看到 `verifySign()` 方法名，但未确认输入、密钥、返回值和失败分支。
- 仅校验签名，未核对商户/订单/金额/币种/交易状态。
- 仅用来源 IP、Referer、User-Agent 或不可控性未证实的自定义 Header。
- 仅 `if (status == PAID) return`，但状态检查与副作用不原子。
- 仅有 `@Transactional`，但外部调用、消息发布或多个数据源不在同一事务语义内。

### 修复方向
- 使用官方 SDK/协议实现验签，但仍显式校验 SDK 输入、失败处理、商户/订单/金额/币种/状态绑定。
- 金额服务端重算并使用精确类型；状态转换采用数据库条件更新、唯一约束和影响行数判定。
- 回调去重、状态更新和本地副作用事务化；跨系统副作用使用 outbox/幂等消费者与对账补偿。
- 对支付平台密钥/证书做环境隔离、轮换和审计；生产不接受测试渠道配置。

---

## 5.7 跨接口组合、异步任务与失败路径

同一业务能力往往同时存在用户 API、管理 API、批量导入、MQ 消费、定时补偿和内部 RPC。单个入口安全不代表业务安全。

### 高频语义缺陷
- 创建接口校验 owner/tenant/amount，更新、批量、管理或重试入口直接复用实体写库，绕过原校验。
- 多步流程只靠前端顺序，后端允许直接调用确认/完成步骤，或步骤 token 未绑定主体、对象和前一步结果。
- API v1/v2、REST/GraphQL、同步/异步入口使用不同 Service，权限或状态机不一致。
- 异常被吞掉后仍返回成功；事务回滚但 MQ/邮件/第三方调用已发生；补偿任务重复执行副作用。
- 缓存或副本中的旧状态被用作权限/额度判断，写库时未再次做条件约束。

### 审计动作
1. 以聚合 ID 搜索所有读写点，不只搜索路由；把 Controller、Service、Mapper、Listener、Job、RPC Provider 和管理员工具放到同一入口表。
2. 找出权威强制点。若规则只散落在 Controller，应逐个比较其他入口是否漏掉；优先要求领域 Service/数据库约束统一收口。
3. 对正常、重复、并发、乱序、超时、取消、异常、重试和补偿分别推演状态与副作用。
4. 检查每个失败分支最终返回值、事务状态、消息 ACK 和重试行为，确认不会“对外成功、内部失败”或“内部成功、对外失败后重复执行”。

---

## 5.8 审批、额度、时间与职责分离

### 审批语义
- maker/checker、申请/审批、提交/复核等流程必须限制同一主体自审、自批或通过代理身份绕过；角色正确仍需校验“审批人不能是申请人”等关系约束。
- 审批对象应绑定提交时的不可变快照或版本。审批后再修改金额、收款账户、权限集合等关键字段，必须使旧审批失效并重新审批。
- 驳回、撤回、过期、重新提交和管理员补单不能跳过原始校验；审批 token/任务 ID 必须绑定主体、对象、版本和动作。

### 额度与计数语义
- 明确额度维度：按用户、账户、设备、租户、收款方、渠道、自然日/滚动窗口还是全局累计；只限制单请求金额不足以限制拆单和多渠道累计。
- 多币种额度先用可信汇率和统一基准换算，并固定精度/舍入；并发累计必须使用原子条件更新或事务内聚合约束。
- 次数、库存、名额、优惠资格和一次性 token 必须在成功消费时原子失效；异常回滚和补偿不能恢复成可重复使用的错误状态。

### 时间语义
- 校验创建、提交、处理和平台事件时间分别由谁产生；客户端时间不能决定优惠有效期、支付成功或审批顺序。
- 明确时区、夏令时、边界包含关系、时钟漂移和过期后的重试策略；缓存 TTL 不等于数据库业务状态已过期。
- 对延迟 MQ、定时补偿和回调重试，按“事件发生时间 + 当前合法状态 + 版本”共同判断，不能只比较到达时间。

---

## 通用输出
业务逻辑漏洞除业务前提、攻击者目标和绕过步骤外，必须写清：

- 涉及的主体/租户、业务聚合和全部相关入口。
- 声明的前置条件、合法状态转换与被破坏的不变量。
- 权威字段来源，哪些字段被错误信任或在错误顺序中覆盖。
- 并发/幂等/事务/唯一约束及副作用边界。
- 异常、重试、补偿、ACK 或对账路径如何放大影响。

验证常需多步交互；优先在本地测试或隔离沙箱中验证。对生产支付/退款/发货等会改变状态的流程，不发送伪造回调或执行真实交易，仅保留源码证据并按 `08-verification.md` 标注验证限制。
