# 语言专项：Rust

Rust 的所有权/借用检查在**安全子集**内消除了绝大多数内存漏洞（溢出/UAF/数据竞争）。因此 Rust 审计重心转向：**`unsafe` 块与 FFI 边界（内存安全，见 07）、逻辑漏洞、panic/DoS、整数溢出、依赖 unsound(RUSTSEC)、以及和其他语言一样的注入/认证/业务类问题**。通用类别见 `01`–`11`。source：Web 框架 extractor（Actix `web::Query/Json/Path`、Axum `Query/Json/Path`、Rocket）、`std::env::args/var`、`io::Read`、网络/消息。

---

## R.1 `unsafe` 与 FFI（内存安全，指向 07）
Rust 内存漏洞几乎只在 `unsafe`/FFI。逐个 `unsafe` 块论证其安全不变量：
| 模式 | 风险 |
|------|------|
| `*ptr` / `ptr::read/write` | 裸指针解引用越界/悬垂 |
| `slice::from_raw_parts(ptr, len)` | len 错误 → OOB |
| `Vec::set_len` | 暴露未初始化元素 |
| `mem::transmute` | 类型/生命周期错误 |
| `get_unchecked`/`unwrap_unchecked` | 跳过边界检查 |
| `extern "C"` / `libc::` / `Box::from_raw`/`into_raw` | FFI 指针/生命周期/free 配对 |
| unsound 安全 API | 内部 `unsafe` 未维持不变量，调用者触发 UB |
```
grep -nE '\bunsafe\b|from_raw_parts|set_len|transmute|get_unchecked|unwrap_unchecked|Box::from_raw|into_raw|extern\s+"C"|libc::|std::ptr::'
```
判定：每个 `unsafe` 是否维持长度/对齐/生命周期/别名不变量；不可信数据能否破坏它（按 07 MEMORY 主线闭合）。**FFI 边界 panic 是 UB**，应 `catch_unwind`。

## R.2 panic / DoS（可用性）
不是内存安全问题，但用户可控输入触发 panic 使服务崩溃（DoS）：
| 模式 | 风险 |
|------|------|
| `.unwrap()`/`.expect()` on 用户数据 | `None`/`Err` → panic |
| 数组/slice 索引 `a[i]` i 可控 | 越界 panic |
| 整数除零、`.parse().unwrap()` | panic |
| `unreachable!`/`panic!`/`assert!` 用户可达 | panic |
| 递归/无界分配（大 `Vec::with_capacity(user_n)`） | 内存耗尽 DoS |
```
grep -nE '\.unwrap\(\)|\.expect\(|panic!|unreachable!|assert!|\[[a-z_]+\]|with_capacity\(|\.parse\(\)'
```
判定：Web/服务端在用户可控输入上 `unwrap`/索引 → DoS（中危）；应改 `?`/`match`/`get()`/`checked_*`。

## R.3 整数溢出
- **release 默认 wrapping（不 panic）**，debug 才 panic。金额/长度/索引计算溢出可致逻辑或内存问题（配合 `unsafe`）。
- 用 `checked_add`/`saturating_*`/`wrapping_*`(显式)/`overflow-checks=true`。
```
grep -nE '\+|\*|-|as usize|as u32|as i32|checked_|saturating_|wrapping_|overflow-checks'
```
判定：安全敏感算术（长度、金额、缓冲大小）未用 checked 且 release 关溢出检查 → 风险；`Cargo.toml [profile.release] overflow-checks` 状态见 10。

## R.4 命令执行（见 01）
- `Command::new(bin).arg(x)` **不经 shell**，较安全；`Command::new("sh").arg("-c").arg(user)` → 注入。
- 参数注入（危险参数）仍需看。
```
grep -nE 'Command::new|\.arg\(|"sh".*"-c"|process::Command'
```

## R.5 SQL（见 01）
- `sqlx::query!`/`query("...").bind(x)` 编译期校验+参数化安全；`format!("... {}", x)` 拼 SQL 危险。
- `diesel` 类型安全；`sql_query` 拼接危险。
```
grep -nE 'sqlx::query|\.bind\(|format!.*(SELECT|INSERT|UPDATE|DELETE)|sql_query|diesel'
```

## R.6 反序列化（见 04）
- `serde`(JSON/YAML/TOML) 类型驱动，比动态语言安全得多；风险在**反序列化到会触发副作用的类型**或 `#[serde(deserialize_with)]` 自定义逻辑、`bincode`/`rmp` 对不可信数据无大小限制（DoS）。
- 避免 `serde_yaml`/其他解析器对不可信超大输入无限制。
```
grep -nE 'serde|deserialize|from_str|from_slice|bincode|serde_yaml|rmp'
```

## R.7 SSRF / 路径 / 模板 / XSS（见 04）
- SSRF：`reqwest`/`hyper`/`ureq`/`TcpStream::connect` + 用户 URL；reqwest 默认跟重定向。
- 路径：`Path::join(base, user)`（绝对路径逃逸）、`fs::read`；用 `canonicalize` + 前缀校验；Rust 1.x 无内置路径沙箱。
- 模板：Tera/Askama/handlebars 用户控制模板 → SSTI；Askama 编译期模板较安全。
- XSS：模板是否自动转义、`|safe` 类关闭。
```
grep -nE 'reqwest|hyper|ureq|TcpStream::connect|Path::join|fs::read|canonicalize|Tera|Askama|handlebars'
```

## R.8 认证/授权/密码/JWT（见 02/03）
- JWT：`jsonwebtoken` crate 的 `Validation` 是否校验 `alg`/`exp`/`aud`/`iss`；接受多算法或不校验危险。
- 密码：用 `argon2`/`bcrypt` crate，非裸 hash。
- 随机：安全场景用 `OsRng`/`getrandom`，非 `rand::thread_rng` 于密钥（thread_rng 多数场景可，但密钥/token 用 CSPRNG 明确）。
```
grep -nE 'jsonwebtoken|Validation|argon2|bcrypt|OsRng|thread_rng|getrandom'
```

## R.9 依赖 / unsound（见 06）
- **`cargo audit`**（RUSTSEC 数据库）：大量条目是 unsound（安全 API 藏 UB）、DoS、unmaintained。
- `cargo deny` 检查许可/来源/重复。
- 关注含大量 `unsafe` 的解析/编解码 crate 与 native 绑定（`openssl`/`ring`）。

## R.10 逻辑 / 业务 / 并发
- 业务逻辑漏洞（越权、状态机、支付）与语言无关，见 02/05/09。
- 并发：借用检查防数据竞争，但 `Mutex` 死锁、逻辑竞态(TOCTOU)、`Arc<Mutex>` 误用仍在（见 05）。

---

## Rust 审计输出要点
`unsafe`/FFI 按 07 内存主线闭合并写清安全不变量论证。panic/DoS 写清用户可控触发点与建议（`?`/`get`/`checked_*`）。整数溢出注明 release 溢出检查状态。业务/注入/认证类与其他语言一致。依赖用 `cargo audit` 结果，unsound 条目说明是否可达。
