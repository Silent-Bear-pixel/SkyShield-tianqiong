# 框架识别与高危点速查（多语言）

阶段0 用于快速判定项目用了哪些语言/框架/版本，并定位各框架特有的高危面。**识别靠读依赖清单 + 关键文件/注解，不要臆测版本。** 识别出的"语言/框架@版本"清单交 `06-dependencies.md` 做 CVE 比对。

---

## 语言判定信号

| 语言 | 文件/扩展 | 依赖清单 | 运行时线索 |
|------|-----------|----------|-----------|
| PHP | `*.php`/`*.phtml` | `composer.json`/`composer.lock` | `php.ini`、`index.php`、`.htaccess` |
| Python | `*.py` | `requirements.txt`/`pyproject.toml`/`Pipfile` | `manage.py`(Django)、`wsgi.py`/`asgi.py`、venv |
| Go | `*.go` | `go.mod`/`go.sum` | `main.go`、`Makefile` |
| C# / .NET | `*.cs`/`*.cshtml`/`*.aspx` | `*.csproj`/`*.sln`/`packages.config` | `web.config`/`appsettings.json`、`Program.cs` |
| C | `*.c`/`*.h` | `CMakeLists.txt`/`Makefile`/`configure` | 编译脚本 |
| C++ | `*.cc`/`*.cpp`/`*.cxx`/`*.hpp` | `CMakeLists.txt`/`conanfile`/`vcpkg.json` | 同 |
| Rust | `*.rs` | `Cargo.toml`/`Cargo.lock` | `src/main.rs`/`src/lib.rs` |

> 多语言/polyglot 仓库：分别识别每门语言的服务/模块边界，按语言派发 worker（见 SKILL.md）。

---

## 各语言 Web / 应用框架识别

### PHP
| 框架 | 信号 | 高危面 |
|------|------|--------|
| Laravel | `composer.json` `laravel/framework`、`artisan`、`app/Http` | Ignition RCE(CVE-2021-3129)、APP_KEY 泄露→反序列化、`fill()` mass assignment、Blade `{!! !!}` |
| ThinkPHP | `topthink/framework`、`think` | 多版本 RCE（`invokeFunction`/`__construct`/5.0.23），中文项目高频 |
| Symfony | `symfony/*`、`bin/console` | secret 泄露、fragment、反序列化、Twig SSTI |
| CodeIgniter/Yii/CakePHP | 对应包 | 各自 RCE/SQLi 历史 |
| WordPress/Drupal(如遇) | `wp-config.php`/`core/` | 插件漏洞、Drupalgeddon |

### Python
| 框架 | 信号 | 高危面 |
|------|------|--------|
| Django | `manage.py`、`settings.py`、`django` | `DEBUG=True`、`SECRET_KEY`、`.raw()/.extra()` SQLi、`mark_safe`、admin 弱口令 |
| Flask | `flask`、`app.run` | `debug=True`(console PIN RCE)、`SECRET_KEY`(session 伪造)、`render_template_string` SSTI |
| FastAPI | `fastapi`、`uvicorn` | `/docs` 暴露、依赖注入鉴权、Pydantic 边界 |
| Tornado/aiohttp/Bottle | 对应包 | 模板注入、路由鉴权 |
| DRF | `rest_framework` | `permission_classes` 缺失、serializer 字段越权 |

### Go
| 框架 | 信号 | 高危面 |
|------|------|--------|
| Gin | `gin-gonic/gin` | 中间件 `c.Next`/未 `return`、`ShouldBind` mass assignment |
| Echo/Fiber/Beego | 对应包 | 路由鉴权、绑定 |
| gRPC | `google.golang.org/grpc` | interceptor 鉴权、reflection 暴露 |
| net/http 原生 | 标准库 | `text/template` XSS、pprof 暴露、路径清洗 |

### .NET
| 框架 | 信号 | 高危面 |
|------|------|--------|
| ASP.NET Core | `Microsoft.AspNetCore`、`Program.cs`/`Startup.cs` | `[Authorize]` 缺失、mass assignment、dev exception page、Swagger 生产 |
| ASP.NET MVC/WebForms(Framework) | `System.Web`、`*.aspx`/`Global.asax` | **ViewState 反序列化**、Request Validation、machineKey、`@Html.Raw` |
| WCF / Web API | `System.ServiceModel` | 反序列化、endpoint 鉴权 |
| Blazor | `*.razor` | 组件鉴权、反序列化 |

### C/C++
| 类型 | 信号 | 高危面 |
|------|------|--------|
| 网络服务/守护进程 | socket/epoll/`main` | 内存破坏、协议解析、setuid、TOCTOU（见 07） |
| CGI/嵌入式 Web | CGI 环境变量 | 命令注入、缓冲区、路径 |
| Qt/GUI | `QtCore`/`.pro`/`.ui` | 反序列化(`QDataStream`)、路径、进程调用 |
| 库/解析器 | `CMakeLists` | 内存破坏（fuzzing 面） |

### Rust
| 框架 | 信号 | 高危面 |
|------|------|--------|
| Actix-web | `actix-web` | extractor 边界、`unsafe`(历史)、panic DoS |
| Axum/Warp/Rocket | 对应 crate | 提取器鉴权、模板 SSTI、panic |
| Tonic(gRPC) | `tonic` | interceptor 鉴权 |
| 含大量 unsafe 的 crate | `unsafe`/FFI | 内存安全(见 07)、RUSTSEC |

---

## ORM / 数据访问识别（决定 SQLi 判定）
| 语言 | ORM/库 | 安全出口 | 危险出口 |
|------|--------|----------|----------|
| PHP | PDO/Eloquent/Doctrine | 预处理/`?`绑定 | `DB::raw`/`whereRaw`/`mysqli` 拼接 |
| Python | SQLAlchemy/Django ORM/peewee | `text().bindparams`/`filter()` | `.raw()/.extra()`/`text("..."+x)` |
| Go | database/sql/GORM/sqlx | `?` 占位/`Where("a=?",x)` | `Sprintf`/`Raw`/`Where("a="+x)` |
| .NET | EF Core/Dapper | LINQ/`FromSqlInterpolated`/参数 | `FromSqlRaw`/`SqlCommand("..."+x)` |
| Rust | sqlx/diesel/sea-orm | `query!`/`bind` | `format!` 拼 SQL/`sql_query` |
| C/C++ | sqlite3/mysqlclient/libpq | `prepare`+`bind` | `sqlite3_exec` 拼接 |

---

## 模板引擎识别（决定 XSS/SSTI 判定）
| 语言 | 引擎 | 默认转义 | 不安全出口 |
|------|------|----------|-----------|
| PHP | Blade/Twig/Smarty | Blade/Twig `{{}}` 转义 | Blade `{!! !!}`、Twig `|raw`、Smarty `{php}` |
| Python | Jinja2/Django/Mako | Jinja2/Django 自动转义 | `|safe`/`mark_safe`/`autoescape off`/Mako `${}` |
| Go | html/template vs text/template | `html/template` 转义 | `text/template`(用于 HTML)、`template.HTML()` |
| .NET | Razor | `@x` 转义 | `@Html.Raw`/`HtmlString`/`<%= %>` |
| Rust | Tera/Askama/Handlebars | 视引擎 | `|safe`/原始输出 |

---

## 中间件 / 管理后台 / 默认口令（各语言高频未授权入口）

无论语言，这类组件常自带管理后台或开放接口，最高频问题是**默认凭证、未授权访问、暴露公网**，往往直接通向 RCE 或数据泄露。确认版本后交 `06` 比对 CVE。

| 组件 | 识别信号 | 高危面 |
|------|----------|--------|
| **数据库管理面** | phpMyAdmin、Adminer、pgAdmin、Mongo Express、RedisInsight | 默认/弱口令、未授权、SQL 执行 |
| **Redis/Memcached** | `6379`/`11211`、无密码 | 未授权访问、写 crontab/SSH key、`CONFIG SET` |
| **Elasticsearch/Kibana** | `9200`/`5601` | 未授权、脚本查询、数据泄露 |
| **消息队列** | RabbitMQ(`15672` guest/guest)、Kafka、RocketMQ、NSQ | 管理面未授权、默认口令 |
| **监控/运维** | Prometheus/Grafana(admin/admin)、Consul、Nacos、Apollo、Etcd | 未授权配置读写、SSRF、面板 RCE |
| **CI/容器** | Jenkins(未授权 Script Console→RCE)、GitLab、Harbor、Docker API(`2375`)、K8s API/kubelet | 未授权 → RCE/接管 |
| **应用调试面** | Flask debugger、Django admin、.NET dev page、Go pprof、phpinfo、Swagger/GraphiQL | 见 10 |
| **对象存储** | MinIO(minioadmin/minioadmin)、S3 兼容 | 默认口令、bucket 公开 |
```
grep -rniE 'phpmyadmin|adminer|pgadmin|redis|memcached|elasticsearch|kibana|rabbitmq|guest:guest|admin/admin|minioadmin|jenkins|grafana|nacos|consul|etcd|docker\.sock|2375'
grep -rniE 'default.?pass|password\s*[:=]\s*["'"'"']?(admin|root|123456|password|guest|changeit)'
```
对每个命中：确认 (1) 是否暴露到不可信网络，(2) 是否改默认口令/启用鉴权，(3) 版本是否命中 CVE，(4) 管理面能否进一步 RCE。验证默认口令/未授权属敏感动作，须在授权范围内。

---

## 版本提取提示
- PHP：`composer.lock` 的 `packages[].version` 最准；`composer.json` 是约束。
- Python：`poetry.lock`/`Pipfile.lock`/`pip freeze` 最准；`requirements.txt` 可能是范围。
- Go：`go.mod` 直接依赖 + `go.sum` 校验；`go list -m all` 全树。
- .NET：`packages.lock.json`/`*.csproj` 的 `PackageReference Version`。
- Rust：`Cargo.lock` 精确版本。
- C/C++：`conan.lock`/`vcpkg.json`/系统包管理器（很多是系统库，版本从运行环境确认）。
- 二进制：从嵌入版本信息/`pom.properties` 类元数据/符号/字符串提取（见 00 §0）。
