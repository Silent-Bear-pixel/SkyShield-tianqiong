# 第七类：内存安全（C / C++ / Rust unsafe / FFI 专项）

内存破坏是 C/C++ 及 `unsafe` Rust / FFI 边界最高危的类别。本文件指导：**分配/使用/释放生命周期追踪（MEMORY 主线）→ 危险模式定位 → 可控性判定 → 隔离环境验证 → 报告**。对纯托管语言（PHP/Python/.NET/Go 常规代码）一般不适用，但它们的 **cgo/FFI/native 扩展/`unsafe`** 边界仍需按本类审计。

---

## 7.1 MEMORY 主线：追踪什么

内存漏洞 = 内存的**分配、使用、释放**在**边界、生命周期或所有权**上被违反，且外部数据能影响破坏结果。每个发现要闭合：

```
分配点(alloc/栈帧/构造) → 使用点(读/写/解引用) → 释放点(free/析构/作用域结束)
        ↑ 长度/索引/边界来源(常量? 外部可控?)      ↑ 破坏类型与后果
```

破坏后果分级：崩溃(DoS) < 信息泄露(越界读/未初始化) < 内存写(可能劫持执行流) < 稳定的执行流劫持(RCE)。

---

## 7.2 危险模式清单（C/C++）

| 类别 | 危险 sink / 模式 | 说明 |
|------|------------------|------|
| **栈/堆缓冲区溢出** | `strcpy`/`strcat`/`sprintf`/`gets`/`scanf("%s")`/`memcpy(dst, src, n)` n 可控 | 无边界的复制；`memcpy`/`memmove` 长度来自外部且未校验 |
| **越界读写(OOB)** | `arr[i]` i 外部可控、指针算术 `p+off`、`buf[len]` off-by-one | 循环边界、`<=` vs `<`、有符号索引负数 |
| **Use-After-Free (UAF)** | `free(p)` 后仍用 `p`、悬垂指针、迭代器失效(`vector` 重分配后旧迭代器/引用) | 释放后未置空；容器扩容使旧引用失效 |
| **Double Free** | 同一指针 `free` 两次、错误的错误处理路径重复释放 | 异常/goto 清理路径重复 |
| **未初始化内存** | 用未初始化栈变量/堆块 (`malloc` 未清零) | 信息泄露、逻辑错误 |
| **整数溢出→内存破坏** | `malloc(a*b)`/`len+1` 溢出、有符号/无符号混用、截断 | 分配过小后越界写；`size_t` 环绕 |
| **格式化字符串** | `printf(user)`/`fprintf(f, user)`/`syslog(user)` 用户控制格式串 | `%n` 写内存、`%x`/`%s` 泄露/崩溃 |
| **类型混淆** | C++ 错误 `static_cast`/`reinterpret_cast`/union 误用 | 对象布局错误访问 |
| **命令/路径**（非内存但常见于 C） | `system`/`popen`/`exec*` 见 01 | |
| **竞态 TOCTOU** | `access()` 后 `open()`、`stat` 后操作、临时文件竞态 (`mktemp`) | 见下 7.4 |

### 审计动作
```
grep -nE '\bstrcpy\b|\bstrcat\b|\bsprintf\b|\bgets\b|\bscanf\b|\bmemcpy\b|\bmemmove\b|\balloca\b|\bstrncpy\b|\bstrncat\b'
grep -nE '\bmalloc\b|\bcalloc\b|\brealloc\b|\bfree\b|\bnew\b|\bdelete\b'
grep -nE 'printf\s*\([^",)]*\)|fprintf\s*\([^,]*,[^",]*\)|syslog\s*\([^,]*,[^",]*\)'   # 格式串疑似用户可控
grep -nE '\[[a-z_]+\]|->|\*\s*\(|reinterpret_cast|static_cast|union'
```
对每处：长度/索引/大小的**来源是否外部可控**；是否有边界检查且检查正确（有符号/整数溢出/off-by-one）；释放后是否再用；分配大小计算是否溢出。

### 判定与降误报
- 长度/边界均为编译期常量或已严格校验（且校验无整数溢出）→ 降级/排除。
- 用了安全替代（`snprintf` 且正确传 size、`strlcpy`、`std::string`/`std::vector`/`std::span`、`gsl::span`、边界检查容器）→ 降置信度，仍看是否有裸指针出口。
- `strncpy` 不保证 null 结尾、`snprintf` 返回值是"本应写入长度"可能 > buf → 常见"以为安全其实不安全"。
- 现代 C++ RAII/智能指针（`unique_ptr`/`shared_ptr`）大幅降低 UAF/double-free，但裸 `.get()`、循环引用、`weak_ptr` 误用仍有风险。

---

## 7.3 Rust `unsafe` 与 FFI

Rust 安全子集由借用检查/所有权保证内存安全；**内存漏洞几乎只出现在 `unsafe` 块、FFI 边界和 unsound 抽象**。

### 危险模式
| 模式 | 说明 |
|------|------|
| `unsafe` 块内裸指针解引用 | `*ptr`、`ptr::read/write`、`from_raw_parts(ptr, len)` len 错误→越界 |
| `slice::from_raw_parts` / `Vec::set_len` | 长度错误或未初始化元素→OOB/UB |
| `mem::transmute` | 类型/生命周期错误转换 |
| `get_unchecked` / `unwrap_unchecked` | 跳过边界检查 |
| **FFI 边界** | `extern "C"` 传入/传出指针、C 字符串（`CStr`/`CString` 生命周期）、回调、`Box::from_raw`/`into_raw` 配对错误 |
| unsound 公开 API | 安全函数内部 `unsafe` 但未维持不变量，调用者可触发 UB |
| 整数溢出 | release 默认 wrapping（不 panic）；长度/索引计算需 `checked_*`/`saturating_*` |
| panic/`unwrap`/`expect` | 不是内存安全问题但可 DoS；FFI 边界 panic 是 UB（应 `catch_unwind`） |

### 审计动作
```
grep -nE '\bunsafe\b|from_raw_parts|set_len|transmute|get_unchecked|unwrap_unchecked|Box::from_raw|into_raw|extern\s+"C"|libc::|std::ptr::'
grep -nE '\.unwrap\(\)|\.expect\(|panic!|unreachable!'   # DoS/FFI panic 面
```
判定：每个 `unsafe` 块必须能论证其维持的安全不变量（长度、对齐、生命周期、别名规则）；外部数据能否破坏该不变量决定是否可利用。RUSTSEC 数据库里大量条目是 unsound（安全 API 下藏 UB），见 06。

---

## 7.4 竞态 / TOCTOU（内存与文件）
- **文件 TOCTOU**：`access()`/`stat()` 检查后 `open()`/操作之间状态可变（符号链接攻击、竞态提权），尤其 **setuid 程序**。用 `open` + `O_NOFOLLOW`/`openat`、`fstat` on fd 而非路径。
- **临时文件**：`tmpnam`/`mktemp`/固定 `/tmp/xxx` 可预测名 → 符号链接/抢占。用 `mkstemp`/`O_EXCL`。
- **内存数据竞争**：C/C++ 无锁并发、错误内存序（`memory_order_relaxed` 误用）、共享变量无同步 = UB；Go cgo 边界；用 TSan 检测。
```
grep -nE '\baccess\b|\bstat\b|\bmktemp\b|\btmpnam\b|\bmkstemp\b|O_CREAT|O_EXCL|symlink|readlink|setuid|seteuid|memory_order'
```

---

## 7.5 FFI / native 扩展边界（托管语言调 native）
托管语言本身内存安全，但下列边界会引入内存漏洞，按本类审计对应的 native 侧：
- **Go `cgo`**：`C.malloc`/指针在 Go/C 间传递、`unsafe.Pointer`、`C.CString` 需 `C.free`。
- **Python C 扩展 / `ctypes` / `cffi`**：缓冲区长度、引用计数、GIL；`ctypes` 传错长度→越界。
- **.NET P/Invoke / `unsafe`/`Marshal`**：`Marshal.Copy` 长度、`fixed` 指针、`stackalloc`、`DllImport` 缓冲区。
- **PHP 扩展**：Zend API、`zend_string`、缓冲区处理。
- **Node/JNI 等**（若混入）。
```
grep -nE 'cgo|unsafe\.Pointer|C\.malloc|C\.CString|ctypes|cffi|Marshal\.|DllImport|stackalloc|fixed\s*\(|P/Invoke'
```
判定：跨边界传递的长度/指针/生命周期是否正确，托管侧是否把不可信长度直接传给 native 缓冲操作。

---

## 7.6 验证（隔离环境优先，见 08 §8.4b）
- 崩溃复现：超长/畸形/边界输入触发 `SIGSEGV`/`SIGABRT`。
- **ASan/UBSan/MSan/TSan** 编译运行捕获精确报告（最有力证据）。
- 调试器（gdb/lldb/WinDbg）证明能否控制 `RIP/EIP`/返回地址/函数指针/vtable → 证明"可控性"即证可利用，**不需**完整 exploit。
- fuzzing（AFL++/libFuzzer/cargo-fuzz）生成 crash 语料作证据。
- **禁止**在生产/共享系统投递利用、写 shellcode、破坏数据。

---

## 7.7 修复方向
- C/C++：用安全函数（`snprintf` 正确传 size、`strlcpy`、`memcpy_s`）；优先 `std::string`/`std::vector`/`std::span`/`std::array` + 边界访问（`.at()`）；智能指针管理生命周期；整数运算前校验（`__builtin_*_overflow`/`SafeInt`）；格式串用常量；启用编译加固（见 10 §10.9）+ ASan CI。
- Rust：最小化 `unsafe`，为每个 `unsafe` 写安全性论证注释；FFI 用 `catch_unwind` 防跨边界 panic；长度/索引用 `checked_*`；release 开 `overflow-checks` 于关键路径；`cargo audit` 跟踪 unsound。
- FFI：验证跨边界长度/指针/生命周期，托管侧不透传不可信长度。

---

## 本类输出要求（07 强制字段）
除通用 7 字段外，内存类必须写清：**分配点 → 使用点 → 释放点**（`文件:行`）、长度/索引/边界的来源与可控性、破坏类型（溢出/UAF/double-free/OOB 读写/整数溢出/格式串/竞态）、破坏后果分级（DoS/信息泄露/内存写/执行流劫持）、编译加固状态（是否 ASan/栈保护/PIE，影响可利用性判定）、以及所属语言与 FFI 边界（若适用）。
