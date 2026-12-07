# 第九类：API 安全专项

面向 REST/JSON、GraphQL、WebSocket/STOMP、gRPC、Webhook、开放平台接口。重点不是单个危险 API，而是**对象、字段、流程、资源消耗和接口资产边界**。

## 导航

- `9.0` API 语义契约；`9.1`–`9.3` 对象/字段/功能授权与过度绑定。
- `9.4`–`9.6` 资源、敏感流程和接口资产；`9.7` 第三方 API/Webhook。
- `9.8` 多版本/解析差异；`9.9` GraphQL、WebSocket、gRPC。

---

## 9.0 API 语义契约与跨入口一致性

API 审计以“主体对资源执行操作”作为最小单位，而不是以某个注解或 URL 为单位。对同一业务聚合，先建立下表，再检查 REST、批量、管理端、异步任务、GraphQL、WebSocket、gRPC 和回调是否共享相同的强制点。

| 维度 | 审计问题 | 证据要求 |
|------|----------|----------|
| 主体/租户 | 凭据、租户和代理身份从哪里来，是否接受 body/query 中的 `userId/tenantId` | 服务端上下文、租户解析和强制条件 |
| 资源/关系 | URL 中的 ID 是否代表当前主体可见的对象，嵌套对象是否同属一个租户 | 归属查询、关联表条件、对象图遍历 |
| 操作 | 读、写、审批、导出、批量、重试、回调是否有不同权限 | 方法/字段/操作级鉴权点 |
| 字段可信源 | 哪些字段可由客户端写入，哪些必须从数据库/服务端/第三方恢复 | DTO 映射、覆盖顺序、持久化字段 |
| 状态/副作用 | 请求是否触发状态转换、消息、支付、通知或外部调用 | 状态机、事务边界、事件/任务调用链 |
| 重放/并发 | 重复、乱序、批量和失败重试是否产生额外效果 | 幂等键、唯一约束、条件更新、去重记录 |
| 多入口一致性 | 版本、Content-Type、method override、网关转发和内部直连是否得到相同授权 | 解析链、路由匹配、网关/容器配置和对比结果 |

### 语义闭合规则

1. 先找同一资源的全生命周期入口（创建、查询、修改、删除、导出、审批、回调、补偿），再判单个接口。
2. 仅在网关或前端隐藏字段不算服务端授权；领域 Service/Repository 的最终条件必须绑定主体、租户和业务状态。
3. `null`、缺省、空数组、空字符串和重复字段可能代表不同操作；必须按实际解析器和 DTO 更新语义判断，不能用“字段不存在”推断安全。
4. 发现 API 缺陷时必须说明攻击者身份、资源/字段、操作、缺失强制点和副作用；不能只写“参数可控”。

---

## 9.1 对象级授权缺失（BOLA / IDOR）

### 高危模式
- URL、查询参数或 JSON body 中出现 `id` / `userId` / `tenantId` / `orderId` / `fileId` / `projectId`，服务端按该 ID 查询/修改/删除对象，但未校验对象归属。
- 多租户系统仅信任请求传入的 `tenantId` / `orgId` / `companyId`。
- 管理端接口复用普通查询方法，缺少作用域限制。

### 审计动作
```
grep -nE '@(Get|Post|Put|Patch|Delete)Mapping|@RequestMapping|@PathVariable|@RequestParam|@RequestBody'
grep -nE 'userId|tenantId|orgId|companyId|orderId|fileId|projectId|selectById|getById|deleteById|updateById'
```
对每个对象操作接口确认：
1. 当前登录主体从服务端上下文取得，而不是信任请求参数。
2. 查询/更新条件包含对象归属约束，如 `WHERE id=? AND owner_id=?` / `tenant_id=?`。
3. 管理员特权路径有明确角色/权限校验。
4. 关联对象也要校验归属：订单属于 A 不代表其中的 `addressId/fileId/couponId` 可由 A 任意替换；父对象与子对象必须在同一主体/租户范围内查询。
5. 列表、搜索、统计、导出、批量和下载接口不能只保护单条详情；分页游标、聚合 ID 和错误响应也不能泄露跨租户存在性。
6. 写入前仍要确认资源状态和归属，避免“先授权后替换 ID”或缓存/异步任务使用未绑定对象。

### 误报排除
- 对象本身是公开资源，设计上允许任意访问。
- ID 仅用于当前登录用户上下文下的二次定位，SQL/ORM 条件已绑定 owner/tenant。
- 资源由服务端按当前主体固定生成，客户端 ID 仅作幂等键且不参与对象选择（需读完整调用链确认）。

---

## 9.2 对象属性级授权缺失（BOPLA）

### 高危模式
- 低权用户可修改 `role`、`isAdmin`、`status`、`balance`、`price`、`tenantId`、`ownerId`、`permission` 等敏感字段。
- 接口直接接收 Entity/DO 并调用 `updateById(entity)`、`save(entity)`、`BeanUtils.copyProperties(req, entity)`。
- 返回完整 Entity，泄露 `passwordHash`、`salt`、`secret`、`accessToken`、`idCard` 等敏感字段。

### 审计动作
```
grep -nE 'BeanUtils\.copyProperties|ModelMapper|mapstruct|updateById|saveOrUpdate|save\(|insert\('
grep -nE 'isAdmin|role|permission|tenantId|ownerId|status|balance|price|password|secret|token|salt'
grep -nE 'return\s+.*(Entity|DO|PO|User|Account)|ResponseEntity\.ok\('
```
检查请求 DTO 是否只暴露允许修改的字段；响应 DTO/VO 是否剔除敏感字段。

### 字段语义核对

对每个字段标注 `client_writable`、`server_derived`、`immutable` 或 `secret`，并检查：

- `ownerId/tenantId/role/status/price/amount/currency` 是否在 Service 层从可信上下文或数据库覆盖，而非只靠 DTO 注解。
- `PATCH` 的“未提供”和“显式 null”是否触发不同更新；Map、嵌套 DTO、数组和 Jackson 多态字段是否扩大写入面。
- 响应中的 `canEdit/isOwner/permission` 等派生字段是否与实际授权一致，是否因批量查询或缓存复用他人上下文。
- 同一字段在创建、修改、导入、管理员修复和 MQ 消费路径上的允许集合是否一致。

### 功能 / 操作级授权（BFLA）

- 对同一资源分别列出 `read/create/update/delete/approve/export/retry/impersonate` 权限；“能读该对象”不自动等于能修改、审批、导出或触发后台任务。
- 找隐藏/内部/管理员/维护入口及未在前端展示的 HTTP method。只用路由前缀、菜单权限或 `hasRole('USER')` 粗粒度保护高影响操作，仍可能缺少功能授权。
- Controller 注解之外，确认 Service/领域命令的调用者约束；内部调用、批量任务、MQ/RPC 和同类 API 可能绕过方法注解。
- 审批/重试/补偿接口还要校验目标对象状态和操作者关系，不能只校验角色。相关状态机与职责分离见 `05-business-logic.md` §5.0/§5.8。

```
grep -nE '@PreAuthorize|@PostAuthorize|@Secured|@RolesAllowed|hasRole|hasAuthority|checkPermission'
grep -nE 'approve|audit|review|export|batch|retry|replay|compensate|impersonate|admin|internal'
```

### 修复
- 请求对象使用专用 DTO，按场景白名单字段映射。
- 服务端强制覆盖敏感字段：`ownerId/currentUserId/tenantId/status/price` 等从可信上下文或数据库取得。
- 响应用 VO/DTO，敏感字段加 `@JsonIgnore` 不是唯一防线，优先不要进入响应对象。

---

## 9.3 Mass Assignment / 过度绑定

### Source
`@RequestBody Entity`、`@ModelAttribute Entity`、Spring 自动参数绑定、Jackson 反序列化到业务实体。

### Sink / 危险写法
| 写法 | 风险 |
|------|------|
| `public void update(@RequestBody User user)` | 请求可绑定实体所有可写字段 |
| `BeanUtils.copyProperties(req, entity)` | 未排除敏感字段 |
| MyBatis-Plus `updateById(entity)` | 将实体字段批量写库 |
| JPA `repository.save(entity)` | 可能创建/覆盖敏感字段 |

### 正则
```
@RequestBody\s+\w*(Entity|DO|PO|User|Account|Order|Role|Permission)
@ModelAttribute\s+\w+
BeanUtils\.copyProperties\(
updateById\(|saveOrUpdate\(|repository\.save\(
```

### 验证
- 优先**只读**验证 BOLA：用 A 的凭据请求**查询类**接口并传入 B 的资源 ID，看是否返回 B 的数据（不改对象）。
- Mass Assignment 运行时验证：在**授权测试账号**上提交页面不应出现的字段（如 `role`、`isAdmin`），优先观察绑定/校验链路（错误信息、回显、日志）；若必须验证持久化，仅改测试账号自有且可回滚的无敏感字段，**禁止**通过 PoC 修改他人数据或生产余额/权限；高危字段以源码确认 + 只读接口为主。

---

## 9.4 资源消耗与限流缺失

### 高危场景
- 登录、短信/邮箱验证码、密码重置、注册、邀请、优惠券领取、导出、搜索、文件上传、批量接口。
- `pageSize` / `limit` / `ids` / `keywords` / 上传大小用户可控且无上限。
- GraphQL 查询深度/复杂度无限制；WebSocket 连接/消息频率无限制。

### 审计动作
```
grep -nE 'login|captcha|sms|email|reset|register|invite|coupon|export|upload|batch|search'
grep -nE 'pageSize|limit|size|offset|ids|List<|MultipartFile|@RequestBody'
grep -nE 'RateLimiter|Bucket4j|resilience4j|Sentinel|limitForPeriod|tryAcquire|captcha|lock'
```
检查是否有 IP/账号/设备/手机号维度限流、验证码重放防护、上传大小限制、分页最大值、批量数量上限和异步任务保护；不要只记录“没有 RateLimiter”，还要估算一次请求对数据库、下游 API、线程池、消息队列和响应内存的放大倍数，以及是否按主体/租户隔离配额。

### 判定
- 认证/验证码/重置类接口无频率限制 = 中高风险。
- 导出/复杂查询无上限可能导致 DoS 或数据批量泄露。
- GraphQL 无深度/复杂度限制 = 高风险。

---

## 9.5 敏感业务流保护不足

### 审计对象
- 修改密码/手机/邮箱、绑定 MFA、解绑银行卡、提现、退款、转账、授权第三方应用、重置密钥。

### 检查点
1. 是否要求重新认证、OTP/MFA 或原密码确认。
2. 是否校验当前用户对目标对象的归属。
3. 是否有幂等、防重放、时间窗和审计日志。
4. 通知类流程是否防止验证码可预测、验证码长期有效、同验证码多次使用。
5. 多步操作的 step token/nonce 是否绑定主体、资源、操作参数和过期时间，是否能直接调用最后一步或换用另一条业务入口。
6. 幂等键是否绑定请求体语义；同一键携带不同金额、收款账户或资源 ID 时必须拒绝，不能返回第一次结果掩盖参数替换。
7. 成功响应是否在持久化和关键副作用完成前返回；失败重试、超时和客户端重放是否会重复执行操作。

### 正则
```
changePassword|resetPassword|bindPhone|bindEmail|mfa|otp|withdraw|refund|transfer|apikey|secret|authorize
verifyCode|captcha|nonce|timestamp|idempotent|audit|log
```

---

## 9.6 接口资产与调试面暴露

### 高风险资产
- Swagger/OpenAPI、Knife4j、Springdoc：`/swagger-ui`、`/v3/api-docs`、`/doc.html`。
- GraphQL：`/graphql`、GraphiQL、introspection 未关闭。
- Actuator 与运维接口见 `10-security-misconfiguration.md`。
- 内部 API 被网关转发到公网，或测试 profile 接口混入生产。

### 审计动作
```
grep -nE 'swagger|springdoc|knife4j|OpenAPI|Docket|GroupedOpenApi'
grep -nE 'GraphQL|graphql|graphiql|introspection'
grep -nE '@Profile|spring\.profiles|dev|test|debug|mock'
```

### 修复
- 生产关闭或加鉴权；API 文档不暴露敏感模型字段、内部路径、示例 token。
- 建立接口清单，标注公网/内网、鉴权方式、敏感等级和责任模块。

---

## 9.7 第三方 API / Webhook 不安全消费

### 高危模式
- Webhook 回调未验签、未校验时间戳/nonce、可重放。
- 服务端调用第三方 URL 时信任返回字段直接授权或改状态。
- OAuth/OIDC 未校验 `state`、`nonce`、`iss`、`aud`、`redirect_uri`。
- 外部 API 返回的 URL/文件名/HTML/Markdown 再进入 SSRF/XSS/路径写入 sink。
- 验签使用解析后重新序列化的 JSON/Map，导致重复字段、编码或字段排序歧义；或把回调中的 `status/amount/owner/tenant` 直接覆盖本地权威值。
- 只校验签名而不绑定订阅、商户、应用、事件类型和本地对象；同一事件可被换到另一租户/订单。
- 去重只存在于单机内存或“先查后插”，重试/并发/多实例下重复触发发货、入账、发券等副作用。
- 处理失败仍返回平台成功 ACK，或落库成功后 ACK 丢失造成重复处理；乱序事件直接按到达顺序覆盖状态。

### 审计动作
```
grep -nE 'webhook|notify|callback|oauth|oidc|state|nonce|redirect_uri|access_token|id_token'
grep -nE 'RestTemplate|WebClient|HttpClient|OkHttp|FeignClient'
grep -nE 'verifySign|checkSign|Hmac|Signature|timestamp|nonce'
```

### 判定
第三方输入也是不可信 source。按“原始报文读取 → 验签 → 订阅/商户/租户/对象绑定 → 条件状态更新/去重 → 副作用 → ACK”闭合回调链：

1. 读取原始报文和 Content-Type，确认验签使用的字节/规范化算法、字符集、空值和重复字段规则。
2. 算法、密钥/证书、`kid`/证书序列号必须来自服务端允许列表；验签失败、密钥缺失和解析异常均 fail closed。
3. 验签成功后，从本地权威数据恢复租户、商户、订单、应付金额、币种和当前状态；逐字段比较回调值，不能只按 `orderId` 接受。
4. 用事件 ID/渠道交易号等唯一键做原子去重，并确认状态更新、去重、关键副作用和 ACK 的事务/消息语义。
5. 推演重复、乱序、过期、跨环境、跨商户、部分成功和网络重试，检查是否有对账/补偿路径。

**验签是必要条件而非充分条件**：仅 IP 白名单、固定 User-Agent、HTTPS 或“调用了 SDK”不能单独闭合结论。支付渠道回调的金额、币种、交易状态、退款累计和 ACK 语义见 `05-business-logic.md` §5.6。

> OAuth2/OIDC 的协议流程强制点（`redirect_uri` 精确白名单、`state`/`nonce`、code 一次性、PKCE）与密码重置流程缺陷见 `02-auth.md` §2.7/§2.8；本节只覆盖"作为第三方消费方/Webhook 接收方"的验签与信任边界。

---

## 9.8 多协议、多版本与解析语义差异

### 关注面

- **重复参数/字段**：网关、WAF、Servlet、Spring MVC、Jackson 对 `id=1&id=2`、重复 JSON key、query+form 同名字段的 first/last/list 取值可能不同；授权判断和实际执行若取不同值，会形成绕过。
- **方法与 Content-Type**：`_method`/`X-HTTP-Method-Override`、`POST` 转 `PUT/DELETE`、JSON 与 form/multipart、`null`/缺省/空数组语义必须一致。
- **路径/版本/网关差异**：尾部 `/`、分号矩阵参数、编码路径、大小写、`/v1`/`/v2`、内部直连和网关转发是否命中同一鉴权规则；不能只审公开路由。
- **批量与异步入口**：单条接口有对象授权但批量 ID、导入文件、导出任务、重试任务只做一次粗粒度校验；批量中的每个对象、字段和副作用都要在服务端复核。
- **缓存与错误语义**：鉴权失败与资源不存在是否可区分导致枚举；带 Cookie/Authorization 的响应是否被共享缓存；缓存 key 是否遗漏租户、Host、查询参数或关键 `Vary` 头。

### 审计动作
```
grep -nE 'HttpMethodOverride|HiddenHttpMethodFilter|X-HTTP-Method-Override|_method'
grep -nE 'getParameterValues|getParameterMap|MultiValueMap|@RequestParam|@RequestBody|ObjectMapper|JsonNode|readTree'
grep -nE 'PathPatternParser|AntPathMatcher|UrlPathHelper|matrix|forwarded|X-Original-URL|X-Rewrite-URL|Cache-Control|Vary'
grep -nE '/v[0-9]+/|batch|bulk|import|export|retry|replay|async|job'
```

对高价值操作至少做“网关入口/内部入口、单条/批量、不同 Content-Type、重复字段、不同版本”五维对照；发现解析差异时，记录**哪个组件取哪个值**以及授权判断和业务执行分别发生在哪里。

---

## 9.9 GraphQL、WebSocket 与 gRPC 的语义授权

### GraphQL

- 在 `Resolver/DataFetcher/@SchemaMapping/@QueryMapping/@MutationMapping` 逐字段确认主体、租户和对象归属；只保护顶层 query 不足以保护嵌套字段、连接关系、`node(id)`/全局 ID 和 mutation input。
- 检查 alias、fragment、批量查询和 DataLoader 是否把不同主体/租户的数据合并到同一缓存；返回字段白名单不能替代字段级授权。
- mutation 必须复用业务状态机、幂等和金额规则；GraphQL 输入中的 `id/ownerId/tenantId/status` 不能覆盖服务端权威值。
- 订阅在建立连接和每条事件推送时都要核对租户/资源范围；连接长期存活时要处理注销、权限变更和 token 过期。

### WebSocket / STOMP

- 握手认证只证明连接身份，不证明每条 `SEND/SUBSCRIBE` 消息有权访问 destination、topic、user queue 或资源；在 `ChannelInterceptor`、handler 和业务 Service 逐层核对。
- 检查 token 放在 query/path（日志泄露）、`Origin`/CSRF、防重连后的身份继承、租户切换和 broker relay 是否绕过应用鉴权。
- 订阅过滤条件、消息 ACK、重放和断线补发应绑定主体与资源；不能让客户端任意指定 `userId/tenantId/destination`。

### gRPC / protobuf

- 认证 metadata、TLS/mTLS、server/client interceptor 和具体 method 的执行顺序要闭合；只在 transport 层鉴权不等于 method/对象授权。
- 对 unary、client/server/bidi stream 分别检查每条消息的主体/租户/资源、deadline、取消和重连；长流不能沿用已过期或已撤销的权限。
- protobuf 的默认值、`oneof`、unknown fields、repeated/map 字段和 JSON transcoding 可能改变“未提供/null/空值”语义；不要把整个 request message 直接 merge 到实体。
- 关闭或保护 reflection、健康检查和 grpc-web 转换面；检查跨服务调用是否把调用方身份、原始用户身份和租户正确传递且不可伪造。

---

## 通用输出
API 安全类发现要写清：
- 攻击者身份：未登录/低权用户/同租户用户/跨租户用户/第三方回调方。
- 被操作对象或字段。
- 缺失的强制点：对象级、字段级、流程级、资源级。
- 业务语义契约：前置条件、状态转换、权威字段来源、不变量、副作用、幂等/并发和失败补偿。
- 多入口对照：单条/批量、不同版本/Content-Type、GraphQL/WS/gRPC/内部直连是否共用强制点。
- 验证方式：两账号对比、额外字段注入、重复/并发/大批量请求、解析差异、Webhook 重放/乱序等；无法安全改变状态时保留源码或本地/沙箱证据。
