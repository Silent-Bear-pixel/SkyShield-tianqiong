# 第九类：API 安全专项（跨语言）

面向 REST/JSON、GraphQL、WebSocket、gRPC、Webhook、开放平台接口。重点不是单个危险 API，而是**对象、字段、流程、资源消耗和接口资产边界**。语言无关。

## 导航
- `9.0` API 语义契约；`9.1`–`9.3` 对象/字段/功能授权与过度绑定。
- `9.4`–`9.6` 资源、敏感流程和接口资产；`9.7` 第三方 API/Webhook。
- `9.8` 多版本/解析差异；`9.9` GraphQL/WebSocket/gRPC。

---

## 9.0 API 语义契约与跨入口一致性

以"主体对资源执行操作"为最小单位，而非某个注解或 URL。对同一业务聚合先建下表，再检查 REST、批量、管理端、异步任务、GraphQL、WebSocket、gRPC 和回调是否共享相同强制点。

| 维度 | 审计问题 | 证据要求 |
|------|----------|----------|
| 主体/租户 | 凭据、租户从哪里来，是否接受 body/query 的 `userId/tenantId` | 服务端上下文、租户解析和强制条件 |
| 资源/关系 | URL 中 ID 是否代表当前主体可见对象，嵌套对象是否同租户 | 归属查询、关联条件、对象图遍历 |
| 操作 | 读/写/审批/导出/批量/重试/回调是否不同权限 | 方法/字段/操作级鉴权点 |
| 字段可信源 | 哪些字段客户端可写，哪些必须服务端/数据库/第三方恢复 | DTO 映射、覆盖顺序、持久化字段 |
| 状态/副作用 | 请求是否触发状态转换/消息/支付/通知/外部调用 | 状态机、事务边界、事件链 |
| 重放/并发 | 重复/乱序/批量/失败重试是否额外效果 | 幂等键、唯一约束、条件更新、去重 |
| 多入口一致性 | 版本/Content-Type/method override/网关/内部直连是否同授权 | 解析链、路由匹配、对比结果 |

### 语义闭合规则
1. 先找同一资源全生命周期入口再判单接口。
2. 网关/前端隐藏字段不算服务端授权；领域服务/数据库最终条件必须绑定主体、租户和业务状态。
3. `null`/缺省/空数组/空字符串/重复字段可能代表不同操作；按实际解析器与 DTO 更新语义判断。
4. 发现缺陷必须说明攻击者身份、资源/字段、操作、缺失强制点和副作用。

---

## 9.1 对象级授权缺失（BOLA / IDOR）

### 高危模式
- URL/query/body 出现 `id/userId/tenantId/orderId/fileId`，服务端按 ID 查/改/删对象但未校验归属。
- 多租户仅信任请求传入 `tenantId/orgId`。
- 管理端接口复用普通查询方法缺作用域限制。
```
grep -nE 'route|Mapping|Path|Query\("id"|params\[|getById|findById|selectById|deleteById|filter\(.*id'
grep -nE 'userId|tenantId|orgId|orderId|fileId|projectId'
```
确认：主体从服务端上下文取得而非信任参数；查询/更新条件含归属约束（`WHERE id=? AND owner_id=?`）；管理路径有角色校验；关联对象也校验归属；列表/搜索/导出/批量不只保护单条详情；写入前确认状态与归属。

误报排除：公开资源设计上允许任意访问；ID 仅在当前用户上下文二次定位且 SQL/ORM 条件已绑定 owner/tenant；服务端按当前主体固定生成、客户端 ID 仅作幂等键。

---

## 9.2 对象属性级授权缺失（BOPLA）与 Mass Assignment

### 高危模式
- 低权用户可改 `role/isAdmin/status/balance/price/tenantId/ownerId/permission` 等敏感字段。
- 接口直接接收实体并整体保存：
  - PHP：`$user->fill($request->all())`(Laravel)、`$model->save($_POST)`。
  - Python：`User(**request.json)`、Django `Model(**data)`、DRF serializer 未限 fields。
  - Go：`json.Unmarshal(body, &entity)` 后直接 save。
  - .NET：`TryUpdateModel`、`[Bind]` 未白名单、`_mapper.Map(dto, entity)` 覆盖敏感字段、EF 直接 attach。
- 返回完整实体泄露 `passwordHash/salt/secret/token/idCard`。
```
grep -nE 'request\.all\(\)|->fill\(|\*\*request|Unmarshal|TryUpdateModel|\[Bind|copyProperties|_mapper\.Map|save\(|Save\('
grep -nE 'isAdmin|role|permission|tenantId|ownerId|status|balance|price|password|secret|token|salt'
```
字段语义核对：对每字段标 `client_writable/server_derived/immutable/secret`；`ownerId/tenantId/role/status/price` 应在服务层从可信上下文覆盖；PATCH 的"未提供"与"显式 null"是否触发不同更新；响应派生字段（`canEdit/isOwner`）是否与实际授权一致。

### 功能/操作级授权（BFLA）
- 对同一资源分列 `read/create/update/delete/approve/export/retry/impersonate` 权限；"能读"不等于能改/审批/导出。
- 找隐藏/内部/管理员/维护入口及未在前端展示的 method；只用路由前缀/菜单权限/粗粒度角色保护高影响操作仍可能缺功能授权。
- handler 注解之外确认服务/领域命令的调用者约束；内部调用/批量/MQ/RPC 可能绕过。

修复：专用 DTO 白名单字段映射；服务端强制覆盖敏感字段；响应用 VO/DTO，敏感字段不进入响应对象。

---

## 9.3 资源消耗与限流缺失

### 高危场景
- 登录、验证码、密码重置、注册、邀请、优惠券、导出、搜索、上传、批量接口。
- `pageSize`/`limit`/`ids`/`keywords`/上传大小用户可控且无上限。
- GraphQL 查询深度/复杂度无限制；WebSocket 连接/消息频率无限制。
```
grep -nE 'login|captcha|sms|email|reset|register|invite|coupon|export|upload|batch|search'
grep -nE 'pageSize|limit|size|offset|ids|RateLimit|rate_limit|Throttle|throttle|Sentinel|tryAcquire'
```
检查是否有 IP/账号/设备/手机号维度限流、验证码重放防护、上传大小限制、分页最大值、批量数量上限；估算一次请求对数据库/下游/线程池/内存的放大倍数，是否按主体/租户隔离配额。

判定：认证/验证码/重置类无频率限制=中高风险；导出/复杂查询无上限可能 DoS/数据批量泄露；GraphQL 无深度/复杂度限制=高风险。

---

## 9.4 敏感业务流保护不足
- 改密码/手机/邮箱、绑 MFA、解绑银行卡、提现、退款、转账、授权第三方、重置密钥。
- 是否要求重新认证/OTP/MFA/原密码确认；是否校验归属；是否有幂等/防重放/时间窗/审计日志。
- 多步操作 step token/nonce 是否绑定主体、资源、操作参数和过期；能否直接调最后一步或换入口。
- 幂等键绑定请求体语义；同一键携带不同金额/账户/资源应拒绝。
- 成功响应是否在持久化和关键副作用完成前返回。

---

## 9.5 接口资产与调试面暴露
- API 文档：`/swagger`、`/openapi`、`/v3/api-docs`、`/redoc`、`/docs`(FastAPI)、`/graphql`+GraphiQL+introspection。
- 各语言运维/调试面见 `10-misconfiguration.md`（Flask debugger、Django admin、.NET dev exception page、pprof(Go `/debug/pprof`)、PHP `phpinfo`）。
- 内部 API 被网关转发公网或测试 profile 混入生产。
```
grep -nE 'swagger|openapi|redoc|graphiql|introspection|/docs|phpinfo|pprof|actuator'
grep -nE 'Profile|profiles|DEBUG|dev|test|mock'
```
修复：生产关闭或加鉴权；文档不暴露敏感模型/内部路径/示例 token；建接口清单标注公网/内网、鉴权、敏感等级。

---

## 9.6 第三方 API / Webhook 不安全消费
### 高危模式
- Webhook 未验签、未校验时间戳/nonce、可重放。
- 服务端调用第三方 URL 信任返回字段直接授权/改状态。
- OAuth/OIDC 未校验 `state/nonce/iss/aud/redirect_uri`。
- 外部 API 返回的 URL/文件名/HTML 再进 SSRF/XSS/路径 sink。
- 验签用解析后重序列化的 JSON/Map；把回调 `status/amount/owner` 直接覆盖本地权威值。
- 只校验签名不绑定订阅/商户/应用/事件类型/本地对象。
- 去重只在单机内存或"先查后插"，重试/并发/多实例重复触发副作用。
```
grep -nE 'webhook|notify|callback|oauth|state|nonce|redirect_uri|access_token'
grep -nE 'verifySign|checkSign|Hmac|Signature|timestamp|nonce|hash_equals|compare_digest|hmac\.Equal'
```
按"原始报文读取 → 验签 → 订阅/商户/租户/对象绑定 → 条件状态更新/去重 → 副作用 → ACK"闭合。**验签是必要非充分条件**：仅 IP 白名单/UA/HTTPS/"调用了 SDK"不能单独闭合。支付渠道回调金额/币种/状态/退款/ACK 语义见 `05-business-logic.md` §5.6；OAuth 协议流程见 `02-auth.md` §2.7。

---

## 9.7 多协议、多版本与解析语义差异
- **重复参数/字段**：网关/WAF/框架对 `id=1&id=2`、重复 JSON key、query+form 同名的 first/last/list 取值可能不同；授权判断和执行取不同值即绕过。
- **方法与 Content-Type**：`_method`/`X-HTTP-Method-Override`、JSON vs form/multipart、`null`/缺省/空数组语义要一致。
- **路径/版本/网关差异**：尾部 `/`、分号矩阵参数、编码路径、大小写、`/v1`/`/v2`、内部直连 vs 网关是否命中同一鉴权。
- **批量与异步入口**：单条有对象授权但批量 ID/导入/导出/重试只做粗粒度校验。
- **缓存与错误语义**：鉴权失败与资源不存在是否可区分导致枚举；带凭据的响应是否被共享缓存。

对高价值操作至少做"网关/内部、单条/批量、不同 Content-Type、重复字段、不同版本"五维对照，记录哪个组件取哪个值、授权与执行分别在哪。

---

## 9.8 GraphQL、WebSocket 与 gRPC 的语义授权
### GraphQL
- 在 resolver/data fetcher 逐字段确认主体、租户和对象归属；只保护顶层 query 不够（嵌套字段、连接关系、`node(id)`、mutation input）。
- alias/fragment/批量查询/DataLoader 是否把不同主体数据合并到同一缓存；返回字段白名单不能替代字段级授权。
- mutation 复用业务状态机/幂等/金额规则；输入中 `id/ownerId/status` 不能覆盖服务端权威值。
- 订阅在建连和每条推送都核对租户/资源范围。

### WebSocket
- 握手认证只证连接身份，不证每条消息有权访问 destination/topic/资源；在拦截器/handler/业务层逐层核对。
- token 放 query/path（日志泄露）、`Origin`/CSRF、重连后身份继承、租户切换。
- 订阅过滤/消息 ACK/重放绑定主体与资源；不让客户端任意指定 `userId/destination`。

### gRPC
- 认证 metadata、TLS/mTLS、interceptor 和具体 method 执行顺序闭合；transport 层鉴权不等于 method/对象授权。
- unary/stream 分别检查每条消息主体/租户/资源、deadline、取消、重连；长流不沿用过期权限。
- protobuf 默认值/`oneof`/unknown fields 可能改变"未提供/null/空值"语义；不整体 merge request 到实体。
- 关闭/保护 reflection、健康检查、grpc-web 转换面。

---

## 通用输出
API 安全发现写清：攻击者身份（未登录/低权/同租户/跨租户/第三方回调方）；被操作对象或字段；缺失强制点（对象/字段/流程/资源级）；业务语义契约；多入口对照（单条/批量、版本/Content-Type、GraphQL/WS/gRPC/内部直连）；验证方式（两账号对比、额外字段注入、重复/并发/大批量、解析差异、Webhook 重放/乱序）。无法安全改变状态时保留源码或本地/沙箱证据。
