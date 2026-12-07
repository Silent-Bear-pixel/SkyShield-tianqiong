# 语言专项：C / C++

C/C++ 特性漏洞以**内存安全**为核心（详见 `07-memory-safety.md`），本文件补充 C/C++ 特有的注入/解析/整数/字符串/并发面与审计动作。source：`argv`/`getenv`/`read`/`recv`/`fread`/`scanf`/文件/网络/IPC/共享内存。

---

## C.1 内存破坏（指向 07）
栈/堆溢出、UAF、double-free、越界读写、未初始化、整数溢出→内存破坏、格式化字符串、类型混淆、TOCTOU——**全部按 `07-memory-safety.md` 的 MEMORY 主线审计**。此处只强调 C/C++ 最高频入口：
```
grep -nE '\bstrcpy\b|\bstrcat\b|\bsprintf\b|\bvsprintf\b|\bgets\b|\bscanf\b|\bmemcpy\b|\bmemmove\b|\balloca\b|\brealloc\b'
```

## C.2 整数问题（安全关键）
- **分配大小溢出**：`malloc(count * size)`、`n + 1`、`len * sizeof(T)` 环绕 → 分配过小后越界写。
- **有符号/无符号混用**：`int len` 传给 `size_t` 参数，负数变巨大值绕过 `if(len < MAX)`。
- **截断**：`(int)size_t`、`short`/`char` 存长度。
- **符号扩展**：`char` 提升为 `int` 带符号。
```
grep -nE '\*\s*sizeof|malloc\s*\([^)]*\*|realloc\s*\([^)]*\*|\+\s*1\s*\)|\(int\)|\(short\)|\(char\)|size_t'
```
判定：分配/长度计算的操作数是否外部可控且无溢出校验；用 `__builtin_mul_overflow`/`SafeInt`/显式上限。

## C.3 命令/进程执行（见 01）
`system`/`popen`（走 `/bin/sh -c`）、`execl`/`execlp`/`execvp`（`p` 系列搜 `PATH`，可 PATH 劫持）、`ShellExecute`/`CreateProcess`(cmd.exe)。
```
grep -nE '\bsystem\b|\bpopen\b|\bexecl|\bexecv|\bexeclp|\bexecvp|CreateProcess|ShellExecute|WinExec'
```
重点：拼接用户输入进 shell；`execvp` 搜 PATH 且工作目录/PATH 可控 → 劫持；setuid 程序调 `system` 且不清 `IFS`/`PATH`/环境。

## C.4 格式化字符串
`printf(user)`、`fprintf(f, user)`、`snprintf(buf, n, user)`、`syslog(pri, user)`、`err`/`warn`。用户控制**格式串**（非参数）→ `%n` 写内存、`%s`/`%x` 泄露/崩溃。
```
grep -nE '(printf|fprintf|snprintf|sprintf|syslog|vprintf|vfprintf)\s*\([^"]*[a-z_]+\s*[,)]'
```
修复：格式串用字面量，用户数据作参数（`printf("%s", user)`）。

## C.5 解析器 / 协议栈 / 文件格式
C/C++ 常写解析器（网络协议、文件格式、编解码），是内存漏洞与逻辑漏洞聚集地：
- 长度字段可信度：TLV/长度前缀是否校验不超过缓冲区、不为负、不整数溢出。
- 状态机边界、递归深度（栈耗尽 DoS）、无限循环。
- 拷贝前长度校验、偏移越界。
适合 **fuzzing**（libFuzzer/AFL++）+ ASan 验证（见 08 §8.4b）。

## C.6 并发 / TOCTOU（见 07 §7.4）
数据竞争(UB)、错误内存序、锁缺失；文件 TOCTOU（`access`+`open`）、临时文件（`mktemp` vs `mkstemp`）、符号链接攻击（尤其 setuid）。用 TSan。

## C.7 危险 API / 弃用函数速查
| 危险 | 安全替代 |
|------|----------|
| `gets` | `fgets`(带 size) |
| `strcpy`/`strcat` | `strlcpy`/`strlcat`/`snprintf`（注意返回值语义） |
| `sprintf` | `snprintf`（正确传 size，注意返回值可 > buf） |
| `scanf("%s")` | `%<width>s` 限宽 或 `fgets`+解析 |
| `atoi`/`atol` | `strtol` + errno/范围校验 |
| `strncpy` | 手动补 `\0`；或 `strlcpy` |
| 裸 `new[]`/`malloc` + 手动管理 | `std::vector`/`std::string`/`std::unique_ptr`/`std::span` |

## C.8 C++ 特有
- 迭代器/引用失效：`vector`/`string` 重分配后旧迭代器/指针/引用悬垂。
- 对象生命周期：返回局部引用/指针、`std::string_view`/`span` 悬垂、`std::move` 后使用。
- 异常安全：构造/析构抛异常导致资源泄漏或 double-free。
- 智能指针误用：`.get()` 裸指针出口、循环引用、`shared_ptr` 线程安全仅计数、`weak_ptr::lock` 未检查。
- 类型转换：`reinterpret_cast`/C 风格转换/union 类型双关。
```
grep -nE 'string_view|span|\.get\(\)|reinterpret_cast|const_cast|std::move|\.data\(\)|c_str\(\)'
```

## C.9 依赖（见 06）
C/C++ 依赖多为系统/网络库（OpenSSL/zlib/libpng/libxml2/curl/FFmpeg 等），版本从 `CMakeLists`/`conanfile`/`vcpkg.json`/系统包获取，交 06 比对 CVE（很多是内存破坏 CVE）。

---

## C/C++ 审计输出要点
每个内存发现按 07 强制字段（分配→使用→释放、长度来源、破坏类型、后果分级、加固状态）。整数问题写清溢出/截断/符号点及其对内存操作的影响。命令执行注明 shell/PATH/setuid 前提。解析器类建议 fuzzing 佐证。编译加固缺失（栈保护/FORTIFY/RELRO/PIE）作为放大项列入（见 10 §10.9）。
