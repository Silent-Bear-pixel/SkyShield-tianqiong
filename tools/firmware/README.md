# 固件静态 Worker

从仓库根目录构建：

```bash
docker build -f tools/firmware/Dockerfile -t skyshield-firmware-worker:1.0 .
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=1g \
  skyshield-firmware-worker:1.0 doctor
```

构建期需下载依赖、Ghidra 和 Grype 数据库；分析运行期没有网络。代理环境可给构建命令添加 `--build-arg HTTP_PROXY --build-arg HTTPS_PROXY`，不将代理或凭据写进 Dockerfile。镜像包含 Ghidra 和漏洞数据库，构建时间及磁盘占用明显高于普通应用镜像。

## 固定版本

| 组件 | 版本 |
| --- | --- |
| REA npm 包 `rea-agents` | 6.10.1 |
| Ghidra | 12.2，归档 SHA256 在 Dockerfile 校验 |
| Java / Node | JDK 25 / Node 24.22.1 |
| Unblob / ubi-reader / Jefferson | 26.6.4 / 0.8.16 / 0.4.8 |
| Binwalk / YARA-X | 3.1.0 / 1.24.0 |
| Syft / Grype | 1.57.2 / 0.122.1 |
| Sasquatch（含 v4 大端工具） | onekey-sec `sasquatch-v4.5.1-6`，amd64/arm64 包 SHA256 在 Dockerfile 校验 |

参考实现：[REA](https://github.com/morluto/rea)、[Ghidra](https://github.com/NationalSecurityAgency/ghidra)、[Unblob](https://github.com/onekey-sec/unblob)、[Binwalk](https://github.com/ReFirmLabs/binwalk)。操作系统包和传递依赖由构建仓库解析；生产应保存构建产物的镜像 digest 和 SBOM，不把版本表视为全部依赖的可重现锁定。

Grype 数据库在构建时下载并离线使用，数据库时间与匹配限制进入分析输出。数据库过期时扫描会明确失败，不能把零输出当作无漏洞。定期用更新的镜像标签刷新数据库，例如构建时 `--no-cache`；运行中不更新同一任务的数据。

## 本地 Server

设置 Server 环境变量后按现有本地部署流程启动：

```bash
export SKYSHIELD_FIRMWARE_DATA_DIR=/absolute/private/firmware
export SKYSHIELD_FIRMWARE_WORKER_IMAGE=skyshield-firmware-worker:1.0
```

目录必须是绝对路径且能由 Server 用户读写；该用户需要访问 Docker daemon。未设置时目录为现有 AI 数据根目录下的 `firmware`。没有 Worker 镜像或 Docker 权限时，Agent 的 firmware_scope 会返回不可用原因，仍可管理项目和镜像。

## Docker Server

v0.1.0 的 `compose.release.yaml` 已包含公开 Worker 镜像和 `tianqiong_firmware_data` 命名卷。Server 设置 `SKYSHIELD_FIRMWARE_DATA_VOLUME` 后，Worker 仅挂载当前镜像文件和任务目录的 Docker volume-subpath，不要求宿主绝对路径一致。该模式需要 Docker Engine 28+。以下 bind mount 配置仅用于既有源码部署。

先用当前源码构建 Server、Frontend、Nginx 镜像，再合并可选配置：

```bash
export SKYSHIELD_FIRMWARE_HOST_ROOT=/absolute/private/firmware
export SKYSHIELD_FIRMWARE_WORKER_IMAGE=skyshield-firmware-worker:1.0
mkdir -p "$SKYSHIELD_FIRMWARE_HOST_ROOT"
chmod 700 "$SKYSHIELD_FIRMWARE_HOST_ROOT"
docker compose -f compose.tianqiong.yaml -f deploy/compose.firmware.example.yaml config --quiet
# 按现有部署的环境、密钥与服务选择执行更新，不混用已有项目名称。
```

Server 容器中的固件目录必须与 Docker daemon 主机的目录**同名同路径**，因为分析容器由 daemon 创建 bind mount。远程 daemon 不能直接读取 Server 本地文件，不能仅改 `DOCKER_HOST` 就认为数据已经共享。可通过 `SKYSHIELD_FIRMWARE_DOCKER_SOCKET` 指定专用/无根 Docker 的 socket。socket 是宿主容器管理权限边界；生产应使用专用分析宿主或专用 daemon，不能仅靠 `:ro` 挂载宣称限制 Docker API 权限。

Worker 无 Docker socket、宿主目录或模型凭据。后端固定使用 `--network none --read-only --cap-drop ALL --security-opt no-new-privileges`，只挂载一份只读镜像与该任务产物目录。REA 不监听 HTTP 端口。

## 资源与覆盖限制

- 上传上限 2 GiB；Nginx 针对镜像路径支持 2050 MiB 请求体并关闭请求缓冲，应用独立验证文件大小。Next 本地环境使用专用流式转发路由，避免外部 rewrite 的 10 MiB 请求克隆限制，不把整份固件复制到前端服务内存。
- 每个解析容器 6 GiB 内存、2 CPU、256 进程，`/tmp` 1 GiB。单次解析调用最多 30 分钟；取消后强制回收该容器。
- 每个 Server 进程同时执行一个重型解析调用，其余调用可取消地排队；排队时间不计入单次解析超时。多 Server 实例需各自配置容量或使用独立分析宿主。
- 解包产物监控上限 2 GiB/100000 项，单文件输出限制 1 GiB。超限记录部分覆盖，不继续扩大解包。
- 工具结果最大 8 MiB；文件/字符串/规则/证据提供分页。巨大反编译结果需要缩小查询范围。
- 这些是解析容器的基础设施保护，不是 AI 任务的预算、轮数或调用次数限制。
- 磁盘按项目保留原件、按运行保留产物和检查点；暂无自动保留期清理。停止任务不会删除已保存证据。

## 格式识别与解包

不按 `.bin` 扩展名推断内容。`inventory`/`regions` 返回 `formatProbe`，包含文件头、HiFlying `HF-LPx70x1 Image` 容器字段及 LZMA 候选；`regions` 同时返回 Binwalk 签名摘要，不能把 `--quiet` 的空标准输出解释为没有签名。

`extract` 对已识别的 HiFlying 256 字节头及文件前 64 KiB 内最多 16 个 LZMA-Alone 候选进行有界验证，支持通用扫描器漏检的 4 KiB 字典。只有完整到达压缩流 EOF、解压长度一致才保留 `decodedPayload`，并记录源偏移、消耗长度、尾随字节及产物 SHA256。HiFlying 还需外层/内层长度一致且无尾随数据；截断、损坏、内存或输出超限会明确保留缺口，不交付部分内容冒充完整产物。LZMA 解码内存上限 128 MiB、输出上限 1 GiB；通用候选仅扫描文件头区域，并非全部格式与分区覆盖。

验证后的载荷继续交给 Unblob 递归解析；无文件系统时仍保留裸程序供字符串、规则及适用的逆向分析使用。`outputDirectory` 为直接解码产物目录（未解码时为通用解包目录），`recursiveDirectory` 为 Unblob 产物目录，`reportPath` 为生产者原始报告。`extractionSummary` 区分输入文件和子任务；Unblob 显示“1 个文件”可能仅表示读过输入。

高熵、`file=data` 或没有子文件都不是加密证据。MCU/RTOS 镜像不一定含 `/etc` 或独立文件系统。REA 不接受某种原始格式时，可以转换为有明确来源记录的分析文件或改用 Ghidra Headless；Agent 根据证据选择下一步，不强制固定调用顺序。

`formats` 动态列出安装的 Unblob 处理器（当前版本 90 个），同时返回每个处理器的外部依赖及缺失项；`doctor` 也检查全体外部依赖，避免把仅安装 Python 包当成完整解包环境。镜像补齐 Sasquatch、EROFS、Lzip 恢复、Partclone、Android sparse 等依赖。处理器数量是能力清单，不是对所有固件的成功率承诺。

对 `regions` 返回的候选分区，Agent 可自主调用 `carve`，指定 `offset` 和 `length`，输出精确字节切片、源偏移和 SHA256，再对切片解包或逆向。无需增加按厂商/文件名分支的代码。切片本身不证明分区解释正确；越界请求拒绝，单次切片最多 1 GiB。

## 裸程序转换与逆向后端

通用裸程序可先调用 `languages`（`query` 筛选、`offset` 分页），发现当前 Ghidra 安装提供的处理器、大小端、变体与编译器规格。`prepare_program` 接受清单中的 `languageId`、`compilerSpecId` 以及基址、入口和依据，创建保留字节的 raw 加载模型；可用 `contextRegisters` 指定静态解码模式，例如 Cortex-M/Thumb 的 `TMode=0x1`。处理器由安装目录动态发现，不把可选 CPU 固定为某个厂商或 RISC-V。内存映射/上下文加载成功有单独回执；失败时不把默认加载结果当成成功。

```json
{
  "operation": "prepare_program",
  "path": "artifacts/<invocation>/carved.bin",
  "languageId": "MIPS:BE:32:default",
  "compilerSpecId": "default",
  "baseAddress": "0x80000000",
  "entryPoint": "0x80000000",
  "reason": "用实际固件的头部、指令与地址引用支撑 MIPS 大端及加载地址；此处为调用示例"
}
```

RISC-V 还可选择封装为 ELF32/ELF64，保留源字节，添加分析用加载段、入口和 ISA/ABI 声明。参数示例（地址和 ABI 必须由各自固件的证据/假设说明支撑）：

```json
{
  "operation": "prepare_program",
  "path": "artifacts/<invocation>/extracted/payload-00000100.bin",
  "architecture": "riscv32",
  "baseAddress": "0x23000000",
  "entryPoint": "0x23000000",
  "instructionSet": "rv32imafc",
  "abi": "ilp32f",
  "reason": "芯片字符串、启动代码和 SDK 地址图支持该映射；ABI 为 SDK 推测，需结合反汇编复核"
}
```

返回 `programPath` 和 `analysisModel`，记录源/派生文件 SHA256、逐段地址/文件偏移映射及假设。可以用 `memoryMap` 增加 RAM/ROM 区域；每项为 `address`、`size`、`permissions`，省略 `offset` 表示未初始化，填写则将对应源字节映射到该虚拟地址。校验入口范围、对齐、地址溢出、段重叠及源文件越界。当前转换上限 128 MiB，整个地址模型上限 256 MiB。

对 `programPath` 调用现有的函数列表、搜索、反编译、交叉引用、原生值观察操作：

- `backend=auto`（默认）：显式选择 Ghidra raw 模型时直接使用该模型；标准格式/转换 ELF 先尝试 REA MCP，失败/不可用时保留原因并回退到 Ghidra Headless。
- `backend=rea`：显式使用 REA，保留其原始覆盖报告。
- `backend=ghidra`：直接使用 Ghidra Headless，复用同任务、同文件/脚本版本的私有分析项目；无需每次重新导入。

也可在 `format=raw-binary` 逆向查询中直接附带完整处理器/加载参数，自动准备后查询。其他标准 ELF/PE 等程序可直接选择后端。Headless 支持分页函数查询、反编译文本、字面字符串位置、入向引用和单函数高层 P-code；后者不是完整的跨函数污点分析。相同原始字节采用不同加载模型时，模型登记和分析缓存分别隔离。

生成的 ELF 头、节权限和调用约定属于**分析配置**，不代表原固件编译选项，不能拿它们判定 NX/PIE/RELRO 等加固状态。后续工具查询会携带 `analysisModel`。当前 REA 6.10.1 不接受 single-float RISC-V ELF 时，自动回退保留原 ABI 声明，不改成 double-float 迁就工具。Ghidra 通用浮点模型对该 ABI 的浮点/聚合类型传参尚未校准，结果明确提示指令级复核；该局限不阻止函数恢复和其他静态分析。

全部转换、导入、反编译均在原有离线容器中进行，不执行上传固件。工具命令使用结构化参数，不向 Agent 开放宿主执行或其他任务的工作目录。

## 验证

```bash
python3 -m unittest discover -s tools/firmware -p 'test_*.py'
# 已构建镜像后实跑离线工具；只编译测试 ELF，不执行它。
python3 tools/firmware/smoke_worker.py
# 验证 Wi-Fi/HTTP 线索到代码的链路，包含去符号样本；不执行测试程序。
python3 tools/firmware/smoke_memory.py
# 用生成的文件系统样本验证多格式解包和候选区域切片。
python3 tools/firmware/smoke_formats.py
cd server
go test ./internal/modules/firmware/... ./internal/airuntime ./internal/bootstrap
# 只允许名称以 skyshield_workbench_test_ 开头的隔离 PostgreSQL 数据库。
SKYSHIELD_FIRMWARE_TEST_DSN='postgres://.../skyshield_workbench_test_firmware?sslmode=disable' \
  go test ./cmd/server -run '^TestFirmwareWorkbenchPostgres$' -count=1
```

前端验证：

```bash
cd frontend
pnpm exec tsc --noEmit --incremental false
pnpm exec vitest run services/__tests__/firmware-chat.service.test.ts \
  services/__tests__/chat-workspace-deletion.test.ts
```

PostgreSQL 集成测试覆盖迁移重复执行、跨用户/项目边界、不可变镜像与证据、租约失效、重复创建、报告一致性、31 项完成条件、禁止动态复测，以及真实 ARTEX 主聊天循环中的专用 Agent 路由和报告返回。模型本身使用确定性 fixture，不需要外部模型密钥。

2026-11-24 在本地 Linux amd64 环境完成以下验证：

- Worker 镜像构建、16 项工具发现；真实离线运行 ELF 读取、YARA-X、REA/Ghidra 函数恢复/反编译/原生值流/字符串、Binwalk、Unblob、Syft 和 Grype。测试程序未执行。
- 隔离 PostgreSQL 上通过 HTTP multipart 上传 12 MiB 固件；权限、存储、迁移、报告修订号、ARTEX 主聊天与规划完成门槛测试通过。
- 前端 TypeScript、相关 ESLint 和 22 项定向单元测试通过。浏览器使用测试 API 数据验证项目概况、指定镜像的聊天入口、AI 任务页面、12 MiB 流式上传、未知/未检查区分及报告下载；它不是外部模型漏洞能力评测。
- Server 编译、运行时/装配回归、Compose 配置合并与 Nginx 配置检查通过。

扩大执行 `go test ./cmd/server` 时，既有 `TestInitialSchemaDefinesNotificationHardCut` 因初始通知表枚举与当前通知种类列表不一致失败；本次没有修改该初始迁移或通知模块。固件集成测试与 migration manifest 校验通过。未在现有运行实例上执行升级或数据库迁移。

2026-11-25 解析修复验证：14 项 Python 回归、固件 Go 模块测试和离线工具链 smoke 均通过；新增 4 KiB 字典封装 → 解压 ELF → REA/Ghidra 查询验证，以及截断、损坏、输出上限和其他分区保留测试。实际上传样本从偏移 `0x100` 完整解出 1,062,168 字节，内外层长度及 EOF 一致，可读取 BL602、UART_THREAD、HTTPD 和构建日期线索。该真实样本为裸程序，其反编译不包含在 ELF fixture 的通过结论中。修复已通过 `local.sh start --no-tools-install` 更新本地实例；既有报告需重新分析后生成，不自动改写历史证据。

2026-11-25 通用加载与后端切换验证：25 项 Python 回归、固件模块/AI 运行时/装配 Go 测试通过。离线 smoke 覆盖原有 x86 ELF/REA、RISC-V raw → ELF → REA，以及保留 `ilp32f` 声明后自动切换 Ghidra 的函数反编译、字符串和缓存 P-code 查询；独立的 MIPS 大端与 ARM Thumb 裸程序均恢复出预期的返回常量。GZIP/TAR、ZIP、SquashFS 均恢复出字节一致的测试文件，未知厂商头部的区域切片也可继续解包。Worker 17 项能力检查通过，Unblob 的 15 个外部依赖均可用。

同日对实际上传样本的已解压载荷，使用记录了依据与假设的 RISC-V 加载模型，经 Ghidra Headless 恢复 4,665 个候选函数；完成入口和主函数反编译，以及 `UART_THREAD` 字符串 → 引用函数 → 193 条高层 P-code 的查询。以上验证只证明这些静态工具路径可用，不代表完整漏洞审计或任意固件均能恢复；未执行样本，也未改写既有任务报告。

通用加载版本已通过 `local.sh start --no-tools-install` 更新现有本地 Server、Agent 和 Worker；前后端健康检查均为 HTTP 200。Worker 镜像为 `sha256:985d67ef9d185a1465b62849bfb37918a5f201e21384301ee98215d27c90b287`，旧镜像保留为 `skyshield-firmware-worker:pre-generic-20261125`。部署与工具验证记录在 `.local/dev-runtime/firmware-diagnostics/20261125-generic/`。

2026-11-25 会话持久化修复：工具参数的流式分发原先仅检查括号闭合，形如 `{"offset":0x100}` 的非法 JSON 会在写入 tool intent 时触发 `persistence_error`；消息累积器又将其替换为 `{}`，造成记录与执行参数不一致。现在流式/非流式入口统一严格检查语法，将非法原文作为字符串 `invalid_input` 保存，普通工具拒绝执行并返回纠错信息，后续模型回合与会话恢复可以继续。真实存储失败仍停止执行，终态提示已补全。地址字符串如 `"0x23000000"` 保持原样，整数参数须使用十进制。

回归覆盖非法十六进制数、尾逗号、截断、非法转义、纠正后继续、已完成结果保留、落盘与恢复、显式 RawInput 工具及真实磁盘错误；Norma llm/harness/transcript/agentcore 与 ARTEX 终态测试通过。扩大检查时 NoA 上下文压缩模块的 5 项测试失败；以修改前行为的独立 overlay 重跑，失败项和数值相同，未在本次持久化修复中改动该模块。现有故障会话已只读验证恢复，历史工具证据及报告不作改写。

该修复已更新本地 Server 和 Agent；前后端健康检查均为 HTTP 200，故障运行的 32 条工具证据仍保留。会话恢复检查重建 41 对工具调用/结果，其中旧版本未完成的调用仍明确标为结果未确认，未自动重放。测试及部署记录保存于 `.local/dev-runtime/firmware-diagnostics/20261125-persistence/`。

2026-11-25 上下文压缩后续修复：NoA 原先将自适应增长下限和上限都设为 50K，导致小窗口压缩过晚、失败提示解除抑制需等待 22.5K token。现在增长区间为 5K–50K，最小重试间隔为 5K；增长提示需达到 45% 窗口占用，按摘要块数量触发合并也需满足最低收益，避免反复压缩很小的摘要。最终请求中的压缩提示和引用标签纳入应急检查。溢出检测接入供应商真实窗口学习，支持千位分隔和常见错误格式，不将 `max_tokens` 输出上限当成上下文窗口，也不扩大已有窗口限制。

先前 5 项适配器失败及新增检查已修复，其中“小窗口无法进入二级压缩”的旧负向断言改为必须成功合并的正向回归；归档链和合并提示测试不再因未触发而跳过。40K 长会话、部分服从压缩、随机错误、多级摘要、按实际窗口收缩、原始记录不变与恢复检查均覆盖；并发检查使用 Go race detector。此调整作用于共用 NoA 运行时，不增加固件 AI 任务预算或工具调用次数限制，也不执行动态验证。

验证结果：NoA 核心与适配器 372 项测试通过；2 项上游提示文本比对因缺少 `acp-kernel` 检出目录按原条件跳过。40K 的三个随机错误长会话尾部峰值为 33,105 / 33,658 / 22,875 token，128K 正常会话两次压缩提示相隔 49 轮。并发 race、Norma 消息/执行/持久化、ARTEX 重放与终态、Server AI 运行时/固件/装配检查通过。通过 `local.sh start --no-tools-install` 更新现有实例；Server 已切换新构建，Agent 已重启连接，前后端健康检查均为 HTTP 200。故障会话文件 SHA256 与升级前一致，32 条工具证据保留。测试及部署记录在 `.local/dev-runtime/firmware-diagnostics/20261125-context-compression/`，旧二进制备份在 `.local/dev-runtime/backups/pre-context-compression-20261125-132905/`。

2026-11-25 最终答复显示修复：任务 10 的最新一轮于 14:15:32 保存报告、14:16:11 保存最终答复（activity 5742），后台已正常结束。共享聊天页面在浏览旧工具记录时冻结可见消息，但轮询仍推进游标；最终答复到达后缺少独立提示，“回到最新”也未恢复滚动锚定，容易表现为停留在工具调用。现在独立跟踪最新用户消息/最终答复，显示本轮结束或错误提示及查看入口；加载最新页时恢复滚动位置，新用户消息会清除上一轮提示。

20 项相关前端回归、TypeScript 与定向 ESLint 检查通过。生产构建上的 Chrome 浏览器验证使用隔离 API fixture，覆盖历史工具列表、后台结束、点击查看完整最终答复（包含真实消息渲染和滚动容器）；不调用外部模型。新前端已部署，健康检查为 HTTP 200，会话文件 SHA256 保持一致。切换中旧前端 SIGTERM 超时，确认监听已关闭后清理了该受管进程，再启动已验证的候选构建；后端进程未中断。记录位于 `.local/dev-runtime/firmware-diagnostics/20261125-final-reply/`。

2026-11-25 静态分析深度与工作台优化：首轮工作流主动返回八类内存安全输入面，新增 `firmware_memory_review` 持久化输入、长度、容量、写入、边界、整数与生命周期证据。字符串/函数枚举不能标记路径已分析；受阻必须有真实恢复或查询尝试，受阻/未知/风险路径不能支持相关检查通过。仅填满 31 个基线结论不能完成报告。新基线版本 1.1 兼容原 1.0 任务继续分析，画像更新保留专项进度；不限制 Agent 自主选取 REA、Ghidra 或其他静态工具的顺序。

项目列表支持行点击和明确的详情入口，分析记录提供独立报告页和直接下载，AI 对话新增“固件项目与报告”入口。正式报告尚未生成时可导出明确标记的当前结果草稿，导出只读并检查数据版本；报告与页面展示专项路径和覆盖限制。主对话登记事实/漏洞必须引用真实意图，修复原固件适配器忽略显式意图、只取空 RunInfo 导致的连线缺失。图谱合并重复起点、过滤悬空关系，按节点/关系变化重新布局、固定卡片尺寸与连接点；历史孤立节点使用明确标识的任务归属虚线，不改写历史推导数据。

验证：18 项前端回归、TypeScript、定向 ESLint、15 项固件单元检查、AI 运行时与装配检查通过；隔离 PostgreSQL 集成验证了旧任务继续、专项与画像保存、无进展报告阻断、事实/漏洞真实连线、报告/草稿导出和跨用户隔离。生产 Chrome fixture 验证项目行点击、独立报告路由、两种实际下载、对话报告入口、历史关系提示及新增节点后的布局；5 个节点无重叠，4 条连线端点距连接点中心约 3.6 像素（连接点半径），无页面错误。验证针对程序行为，未重新运行用户固件的完整模型审计。

现有 Server、Frontend、Agent 已更新，前后端健康检查 HTTP 200；所有固件运行记录与 132 条工具证据校验保持一致。前端发布目录 `.next-skyshield-stage-60b0b47e44394f828445fcf7ec255736`；Worker 工具镜像未变。日志、浏览器截图及校验值保存在 `.local/dev-runtime/firmware-diagnostics/20261125-optimization/`。

2026-11-25 探索图语义后续修正：默认主链固定为“起点 → 意图 → 事实 → 漏洞 / 提示 → 目标”，不按创建时间或目标定义边排列目标。目标定义、已有事实支撑路径中的冗余执行归属边放入可切换的辅助关系；删除上一版用于孤立节点的任务归属虚线。历史缺失关系明确显示待补证，旧任务无目标节点时只展示真实任务定义，状态为未登记证明，不补造证明边。提示回流到新的意图，充分的事实也可直接证明相应目标。连接点固定，返回与跨阶段连线绕过节点，独立事实使用不同的中间通道。

固件漏洞登记现在要求 `fact_ids` 和实际意图、工具证据；事实必须属于本探索且为已确认节点，事实到漏洞/提示的关系与结果在同一事务保存，无效引用整体回滚。提示支持显式事实来源，也能作为下一轮意图的待验证方向。`firmware_workflow start` 在现有任务执行隔离与租约校验内幂等登记实际任务目标；主对话可列出和证明目标。提示与任务起点不能证明目标；固件证明仍需先保存报告并完成专项覆盖，不根据报告存在自动宣告安全目标达成。

验证：6 项图谱单元测试、TypeScript、定向 ESLint、ARTEX Agent/数据库单元检查、固件/AI 运行时/装配检查及隔离 PostgreSQL 集成通过。Chrome 在生产构建上使用隔离 API fixture 验证完整主链、辅助关系开关、提示回流、新节点轮询和旧记录显示；9 个节点无重叠，9 条线不穿过卡片且端点正确，两组独立事实的纵向通道已分开，无页面错误。未启动用户固件的模型审计。

修正已部署到现有实例，前后端健康检查 HTTP 200。2 条固件运行、132 条工具证据、21 个固件图谱节点与 2 条历史关系的完整记录校验均保持一致。当前前端发布目录 `.next-skyshield-stage-de42e3b31cae4921ad986e0776d76a74`；Worker 镜像未变。构建、测试、浏览器截图和前后校验记录在 `.local/dev-runtime/firmware-diagnostics/20261125-exploration-stages/`。


## 深度静态查询与回归

- `triage(path, offset)`：原件或实际解包目录的组件、凭证、Wi-Fi/HTTP 输入与内存写入线索索引，流式读取、40 项分页，跳过符号链接和私有缓存。索引按扫描器版本、加载模型状态、路径/大小/更新时间缓存；协议/写入的重复字面量按文件合并，保留首次字节偏移、查询原文和上下文。二进制线索进入映射字符串→交叉引用→函数分析待办，后续分页保留全部引用；字符串匹配不证明漏洞，原始文件偏移不能用作代码地址。
- `security_map(path, offset)`：Ghidra 符号与交叉引用中的输入/危险操作位置，每页 100 项，附调用者函数。无符号、内联和间接调用需额外追踪。
- `disassemble(path, address|procedure, length, offset)`：默认 4096 字节、最大 65536 字节窗口，100 条指令分页、引用和原始字节预览；不调用反编译器。offset 是窗口内指令序号，可按 nextAddress 开新窗口。
- `recover_function(path, address, reason)`：在已初始化可执行段内，按证据恢复尚未识别的函数，保存到该任务私有 Ghidra 工程；遇到已有函数不强行拆分。恢复结果是分析假设，后续使用 backend=ghidra 复核；REA 的独立工程不自动同步该假设。
- `analyze_function` 可用 decompileSeconds 设置单函数 10–600 秒时限，默认 120 秒；超时返回有界反汇编及 analysisIncomplete，不将其写为完整函数分析。
- REA 清单去重包装，每页 40 项，后续页复用缓存及原始导出证据包。trace_native_values 保留 REA 自身分页，避免对偏移再次切片。

```bash
python3 -m unittest discover -s tools/firmware
python3 tools/firmware/smoke_worker.py skyshield-firmware-worker:1.0
```

冒烟使用自生成 ELF、压缩包、根文件系统和 RISC-V/MIPS/Thumb 样本，验证候选检测、REA 分页缓存、独立反汇编、已有函数恢复、解包与后端回退；只编译和静态解析样本，不执行样本程序。模型端的真实漏洞发现率还需依据实际固件及证据评估，不能用固定 fixture 的通过率替代。
