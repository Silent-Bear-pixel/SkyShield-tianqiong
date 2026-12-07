# system module

- ServerLocationScheduler 只使用单个可取消 one-shot timer 和单个 pending/in-flight self lookup；当前成功在精确 7 天边界刷新，失败在 5 分钟与共享 provider cooldown 的较晚边界重试。

- `GET /v1/admin/system/logEntries` 固定查询 Server source，不接受 caller 覆盖容器、文件、selector 或任意 LogQL。
- `pageSize` 未传时为 200，必须为 `1..500`。前端的 `100/200/500/1000/2000/5000` 仅表示浏览器 latest-N 窗口；Server 对每个请求立即返回最多 500 行，且不保存跨请求的 viewer 累积结果。
- 响应中的 `nextPageToken`、`previousPageToken`、`hasOlder`、`hasNewer`、`caughtUp`、`gap` 和 `gapReason` 是 opaque pagination/follow 合约。Loki 内部上限无法证明同纳秒 cursor 连续性时，必须返回 gap 或 retryable 结果，不得把 cursor 前移并声称已经追平。
- `server_location_snapshot` 只保存当前单 Server 由 FreeIPAPI 观测到的最后成功公网出口位置；`repository` 原子替换完整 singleton，`application.ServerLocationReader` 只投影 `current`/`expired` 成功状态，无成功行即 unknown。

- `GET/PUT/DELETE /v1/admin/system/httpProxy/current` 管理 installation-wide HTTP/HTTPS 出站代理池，仅 active superuser 可操作。PUT 使用 `proxyUrls` 批量追加、`retainProxyIds` 指定保留项（省略保留全部，空数组不保留）；完整批次校验成功后原子保存，完全相同的地址/凭据自动去重，不设代理条数业务上限。旧 encrypted text 内的单地址天然是单元素池；新池使用换行分隔后整体 SecretBox 加密，沿用原 AAD，无数据库迁移。GET 只返回 opaque ID、去除 userinfo 的地址与内存质量统计，不返回凭据。
- Server 的动态代理解析器返回带随机认证信息的 loopback 转发地址，所有接入原解析器的调用和本机 Agent proxy socket 都经过同一代理池；上游凭据不再进入子进程环境。HTTP 根据响应头耗时、HTTPS 根据 CONNECT 建连耗时，结合成功率和当前负载选择代理；新代理和冷却结束的代理优先采样。失败后指数冷却 5–60 秒，HTTP 429/普通目标 5xx 不判为代理故障。所有代理不可用时返回错误，不偷偷直连。只有无请求体的 GET/HEAD/OPTIONS 和业务数据发送前的 CONNECT 可以自动换代理，写请求不会因池切换重放。统计重启清零，不发额外外网探测请求。
- localhost/loopback、`server`、`nginx`、`loki` 的 Server 组件调用保持原有直连规则。Server 默认 HTTP 客户端、受管 AI 工具、Git 子进程、本机 Agent 已接入代理的 HTTP 工具使用动态出口。远程 Agent 与原始 TCP/UDP 流量仍由其自身网络配置负责。已建立的连接不会中途迁移。
- 共享 `engine-go/httpclient` 为受管 HTTP 请求补充随机浏览器 User-Agent 和缺失的 `Accept: */*`；显式请求头及原始 HTTP 重放语义保留。引擎每条命令选择一次 UA；HTTPX 保留自带随机浏览器模式。AI worker 使用独立的 curl 配置和 Python `sitecustomize`，仅在 worker 内为 requests/httpx/urllib 提供浏览器默认头，显式客户端/请求头仍优先，不修改宿主 Python 或证书校验。TLS 指纹、HTTP/2 参数及用户自定义客户端行为不在 UA 默认策略的覆盖范围。
- 验证：`scripts/test-http-proxy-postgres.sh` 使用隔离 PostgreSQL 检查权限、旧配置、批量去重、加密、部分移除和无效批次原子性；`go test -race ./internal/httpoutbound` 检查 HTTP/HTTPS 故障切换、质量选择、冷却恢复、不重放写请求及池耗尽。浏览器脚本 `frontend/scripts/tianqiong-http-proxy-pool-ui-smoke.mjs` 仅通过 HTTP fixtures 验证界面，不修改真实代理设置。
