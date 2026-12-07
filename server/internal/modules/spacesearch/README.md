# 网络空间搜索

本模块提供 FOFA、Hunter（鹰图）和 Shodan 的独立凭据配置、显式分页查询及选中结果同步。生产请求分别固定访问 `https://fofa.info`、`https://hunter.qianxin.com` 和 `https://api.shodan.io`，禁止跟随重定向。凭据由后端按平台分别加密保存，保留已有 FOFA 的加密域；普通查询不返回 API Key，不自动重试计费查询。

三个平台分别注册 `/{provider}Settings/current`（读取、保存、清除及 `/test`）和 `/{provider}Searches`（查询及 `/:search/import`），`provider` 为 `fofa`、`hunter` 或 `shodan`。管理员管理凭据，查询和同步沿用租户角色权限。FOFA 使用 Email + API Key，其他平台只使用 API Key。空 Key 保存保留原凭据，清除操作只影响当前平台。

查询使用各平台原生语法。FOFA 支持历史数据选项，Shodan 沿用原生每页 100 条；平台权限、额度和可访问页数以平台响应为准。FOFA 和 Shodan 的连接测试读取账户信息；Hunter 的测试显式执行一次 `ip="192.0.2.1"` 的最小查询，界面提示可能消耗查询额度。页面加载、平台切换和缓存翻页不会触发新查询。

查询结果由服务端保存为一小时有效的账号专属快照，并绑定平台。同步只接受快照 ID、行号和目标组织/目标，资产内容从快照读取，禁止跨平台、跨用户使用快照。每条结果在独立事务中复用 Catalog 目标创建/组织绑定、原资产应用接口和统一资产登记；失败回滚该行，重复同步使用同一账本结果。不同平台的同一资产由统一资产登记去重，来源观察记录分别保留平台信息。

自动模式根据结果主机的可注册根域名创建或复用目标，并将目标关联到所选组织；子域名、站点和端口仍按原主机登记。根域名按公共后缀规则提取，不依赖搜索平台提供的 domain 字段。IP 结果按地址创建或复用目标；IPv6 literal 受原 Target/HostPort 边界限制，只写统一资产库并返回说明。指定已有目标时必须通过原资产范围校验。搜索平台报告的 IP 关联不伪装为已验证 DNS 记录或漏洞。

参考协议：[FOFA 官方 API](https://fofa.info/api)、[官方 Python SDK](https://fofapro.github.io/fofa-py/_modules/fofa/client.html)、[Shodan 官方 API](https://developer.shodan.io/api)、[Hunter 帮助中心](https://hunter.qianxin.com/home/helpCenter?type=api)、[ProjectDiscovery 的 Hunter 请求实现](https://github.com/projectdiscovery/uncover/tree/main/sources/agent/hunter)。Hunter 帮助中心在开发环境无法直接读取，参数和响应结构对照上述开源客户端，并通过本地协议桩验证；真实账户权限和额度需使用有效 Key 验证。

回归入口：`go test ./internal/modules/spacesearch/...`（在 `server/` 下执行）和根目录 `./scripts/test-space-search-postgres.sh`。后者启动隔离 PostgreSQL，验证迁移、原 FOFA 行为、凭据与快照隔离、重复同步、组织绑定和跨平台资产去重，不访问真实搜索服务或业务数据库。
