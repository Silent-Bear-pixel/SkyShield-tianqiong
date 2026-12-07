# 语言专项：Java / JVM (Kotlin / Scala / Groovy)

Java 特性漏洞重点：**表达式注入(SpEL/OGNL/EL)、原生与组件反序列化 gadget 链、JNDI 注入、MyBatis `${}` SQLi、Shiro/Spring Security 认证绕过、JNI/FFI 内存边界**。通用类别见 `01`–`11`。source：`@RequestParam`/`@PathVariable`/`@RequestBody`/`request.getParameter`/`getHeader`/Cookie/`ObjectInputStream`/MQ 消息/Webhook 字段。

> **深度复用**：本仓库姊妹技能 `java-security-audit` 对 Java 有更细的分类库（反序列化 gadget 链、国产中间件、JWT/Shiro/OAuth 等）。审 Java 项目时**优先按下表跳读 `../java-security-audit/references/` 对应文件**取深度内容，再用本文件与通用 `01`–`11` 补全跨语言一致的记录格式与报告口径。两套内容互补，报告统一按本技能 `templates/`（与 java-security-audit 报告格式一致）。

| 主题 | 本技能通用 | Java 深度复用（java-security-audit/references） |
|------|-----------|-----------------------------------------------|
| 注入(SQL/命令/SpEL/OGNL/JNDI/SSTI) | `01-injection.md` | `01-injection.md`（MyBatis `${}`、SpEL/OGNL RCE、JNDI、Log4Shell 更细） |
| 认证授权(Shiro/JWT/OAuth/越权) | `02-auth.md` | `02-auth.md`（Shiro 路径绕过、JWT kid/jku、Session） |
| 敏感数据/加密/TLS | `03-sensitive-data.md` | `03-sensitive-data.md` |
| XSS/路径/上传/SSRF/XXE | `04-input-validation.md` | `04-input-validation.md` |
| 业务逻辑/支付回调 | `05-business-logic.md` | `05-business-logic.md` |
| 依赖 CVE/供应链 | `06-dependencies.md` | `06-dependencies.md`（fastjson/log4j/shiro/struts2 版本表） |
| **反序列化 gadget 链（专项）** | `04` 概览 | **`07-deserialization.md`（组件识别、CC/CB/TemplatesImpl 链、fastjson autoType 版本表、Shiro-550）** |
| API 安全 | `09-api-security.md` | `09-api-security.md` |
| 安全配置/部署 | `10-misconfiguration.md` | `10-misconfiguration.md` |
| 防护绕过 | `11-bypass-analysis.md` | `11-bypass-analysis.md`（反序列化防护绕过） |
| **框架/国产中间件识别** | `frameworks.md` | **`frameworks.md`（Nacos/XXL-JOB/RuoYi/Druid/SBA 默认口令与未授权 RCE）** |

内存安全(JNI/native)见本技能 `07-memory-safety.md`（§7.5 FFI 边界）。

---

## J.1 表达式注入（SpEL / OGNL / EL）— Java 最高危 RCE 之一
### SpEL
Sink：`ExpressionParser.parseExpression(user).getValue()`、`new SpelExpressionParser()`、`@Value` 拼接、`@PreAuthorize` 拼用户输入、`StandardEvaluationContext`（比 `SimpleEvaluationContext` 危险）。
RCE payload：`T(java.lang.Runtime).getRuntime().exec("id")`、`new java.lang.ProcessBuilder("id").start()`。
### OGNL（Struts2 / 部分框架）
`%{...}`、`Ognl.getValue`、`ActionContext`；Struts2 S2-045/057 等历史 RCE。
### EL（JSP EL / JUEL）
JSP `${}` 进 eval、`ExpressionFactory.createValueExpression` 拼接、双重 EL 评估。
```
grep -nE 'SpelExpressionParser|ExpressionParser|parseExpression|StandardEvaluationContext|getValue\(|Ognl\.|%\{|ExpressionFactory'
```
验证：算术探针 `#{7*7}`/`%{7*7}`→49，再 `T(java.lang.System).getProperty("user.name")` 只读证明；深度见 java-security-audit `01-injection.md` §1.5。

## J.2 反序列化（原生 + 组件 gadget 链）
Sink：`ObjectInputStream.readObject()`/`readUnshared`、fastjson `JSON.parse/parseObject`(autoType)、Jackson `enableDefaultTyping`/`@JsonTypeInfo`、XStream `fromXML`、SnakeYAML `Yaml().load`、Hessian/Kryo、`XMLDecoder.readObject`、Shiro `rememberMe`。
```
grep -nE 'readObject\s*\(|readUnshared|ObjectInputStream|XMLDecoder|JSON\.parse|enableDefaultTyping|@JsonTypeInfo|fromXML|new Yaml\(\)|rememberMe|HessianInput|kryo\.'
```
**gadget 链、fastjson autoType 版本绕过表、safeMode 判定、Shiro-550/721 全部按 java-security-audit `07-deserialization.md` 深挖**。判定要点：黑名单/半开 safeMode/宽 PTV 默认按"可绕过"处理；白名单收敛到具体类才算有效（见通用 `11-bypass-analysis.md` §11.9）。

## J.3 JNDI 注入
Sink：`InitialContext.lookup(user)`、`JndiTemplate.lookup`、用户控制 LDAP/RMI URL、fastjson/jackson 到 `JdbcRowSetImpl`。风险：受影响 JDK/组件下 RCE，至少 SSRF/加载恶意工厂。注意目标 JDK `com.sun.jndi.*.object.trustURLCodebase`。
```
grep -nE 'InitialContext|JndiTemplate|lookup\(|ldap://|rmi://|JdbcRowSetImpl'
```

## J.4 SQL 注入（MyBatis / JPA / JdbcTemplate）
- MyBatis `${param}`（字符串拼接，危险）vs `#{param}`（预编译，安全）；重点 `ORDER BY`/`IN`/`LIKE`/动态表名，看是否白名单。`.xml` mapper 与 `@Select` 注解两处都查。
- JPA `createQuery("..."+x)`/`createNativeQuery` 拼接；JdbcTemplate `queryForList("..."+x)`。
```
grep -nE '\$\{[^}]+\}|createQuery|createNativeQuery|createSQLQuery|queryForList|Statement\.execute'
```

## J.5 认证授权（Shiro / Spring Security / JWT）
- Shiro + Spring 路径匹配差异（Ant `/**` vs `PathMatcher`）→ `/xxx/..;/admin/` 绕过（CVE-2020-1957 类）；`anon`/`authc` 配置。
- Spring Security：`permitAll` 过宽、`csrf().disable()`、`antMatchers` 顺序、`@PreAuthorize` SpEL 写错、`@PreAuthorize` 注解缺失/被注释。
- JWT：弱密钥、`alg:none`、RS256→HS256 混淆、`kid`/`jku`/`x5u` 注入、未校验 `exp`。
- 越权：`@PathVariable Long id` 直接 `selectById` 不校验归属（IDOR/BOLA）。
```
grep -nE 'antMatchers|requestMatchers|permitAll|@PreAuthorize|@Secured|@RequiresRoles|hasRole|csrf\(\)\.disable|ShiroFilter|Jwts|parseClaimsJws|setSigningKey|alg|kid'
```
深度见 java-security-audit `02-auth.md`。

## J.6 XXE / SSRF / 文件 / XSS
- XXE：`DocumentBuilderFactory`/`SAXParserFactory`/`XMLInputFactory`/`SAXReader`/`TransformerFactory` 未禁 DTD/外部实体（`disallow-doctype-decl`）。
- SSRF：`URL.openConnection`/`HttpURLConnection`/`RestTemplate`/`WebClient`/`HttpClient`/`OkHttp`/`Jsoup.connect`/`ImageIO.read(URL)`。
- 路径/上传：`new File(base,user)`、`Files.readAllBytes`、`transferTo(getOriginalFilename())`、ZipSlip。
- XSS：JSP `<%= %>`/`${}`、Thymeleaf `th:utext`、FreeMarker 默认不转义、`@ResponseBody` 返回 HTML。
```
grep -nE 'DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|disallow-doctype|openConnection|RestTemplate|WebClient|new File\(|getOriginalFilename|th:utext|<%='
```

## J.7 命令执行
`Runtime.getRuntime().exec`、`new ProcessBuilder`、Groovy `"cmd".execute()`、`ScriptEngine.eval`（Nashorn/Groovy）。注意 `sh -c` 拼接与参数注入。
```
grep -nE 'Runtime\.getRuntime|getRuntime\(\)\.exec|new\s+ProcessBuilder|ScriptEngine|GroovyShell|\.execute\(\)'
```

## J.8 JNI / native 边界（内存安全，见 07）
- `native` 方法、`System.loadLibrary`/`load`、JNI C/C++ 侧缓冲区/长度处理 → 内存破坏（按 `07-memory-safety.md` §7.5 审 native 侧）。
- JNA/JNR-FFI 传指针/长度错误。
```
grep -nE '\bnative\b|System\.loadLibrary|System\.load|com\.sun\.jna|jnr\.ffi'
```

## J.9 依赖 / 国产中间件（见 06 与 frameworks）
- 高危库：fastjson(<1.2.83)、log4j2(2.0–2.14.1 Log4Shell)、jackson-databind、shiro、struts2、commons-collections(gadget)、snakeyaml、xstream、dubbo、H2/Tomcat。
- **国产中间件/管理后台**：Nacos、XXL-JOB、RuoYi、Druid、Spring Boot Admin、Apollo、RocketMQ、Seata/Sentinel——默认口令/未授权/已知 RCE，是中文 Java 审计最高频入口。**按 java-security-audit `frameworks.md` 末节逐项排查**。
- 版本以 `pom.xml`/`build.gradle`/jar 内 `pom.properties` 为准，交 `06-dependencies.md` 比对。

---

## Java 审计输出要点
反序列化写清入口 sink → 协议/key 条件 → gadget 链(库@版本) → 执行末端 → 验证证据（利用链字段必填）。表达式/JNDI 写清执行上下文与 JDK/组件前提。SQLi 区分 `${}`/拼接/ORM 原生出口。认证/越权按凭据矩阵给 A/B/Admin 对比。国产中间件写清暴露面+默认口令+可达 RCE。所有条目按本技能 `templates/finding-snippet.md`（与 java-security-audit 报告格式一致）填 7 字段，`语言` 字段填 `Java`。
