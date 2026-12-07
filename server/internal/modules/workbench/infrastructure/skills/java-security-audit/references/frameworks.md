# 框架识别与高危点速查 (Frameworks)

阶段0 用于快速判定项目用了哪些框架/版本，并定位各框架特有的高危面。**识别靠读 `pom.xml`/`build.gradle` + 关键注解/类，不要臆测。**

---

## 识别信号

| 框架 | 依赖坐标 | 代码信号 |
|------|----------|----------|
| Spring Framework | `org.springframework:spring-*` | `@Component`/`@Bean`/`ApplicationContext` |
| Spring Boot | `spring-boot-starter-*` | `@SpringBootApplication`、`application.yml`/`.properties` |
| Spring MVC | `spring-webmvc` | `@Controller`/`@RequestMapping` |
| Spring Security | `spring-boot-starter-security`/`spring-security-*` | `WebSecurityConfigurerAdapter`/`SecurityFilterChain`/`@PreAuthorize` |
| MyBatis | `mybatis`/`mybatis-spring`/`mybatis-plus` | `@Mapper`、`*Mapper.xml`、`@Select`/`@Update` |
| Hibernate/JPA | `hibernate-core`/`spring-boot-starter-data-jpa` | `@Entity`/`EntityManager`/`createQuery` |
| Struts2 | `org.apache.struts:struts2-core` | `struts.xml`、`extends ActionSupport` |
| Shiro | `org.apache.shiro:shiro-*` | `ShiroFilterFactoryBean`、`@RequiresPermissions` |
| Dubbo | `org.apache.dubbo`/`com.alibaba.dubbo` | `@DubboService`/`@Reference`、`dubbo.xml` |
| Servlet/JSP | `javax.servlet`/`jakarta.servlet` | `extends HttpServlet`、`web.xml`、`.jsp` |
| JAX-RS | `jersey`/`resteasy` | `@Path`/`@GET` |
| Netty | `io.netty` | `ChannelHandler` |
| Thymeleaf | `spring-boot-starter-thymeleaf` | `.html` + `th:` |
| FreeMarker/Velocity | `freemarker`/`velocity` | `.ftl`/`.vm` |
| GraphQL Java / Spring GraphQL | `graphql-java`/`spring-graphql` | `@SchemaMapping`/`@QueryMapping`/`GraphQL` |
| WebSocket / STOMP | `spring-websocket`/`spring-messaging` | `@MessageMapping`/`WebSocketHandler` |
| gRPC | `io.grpc`/`grpc-spring-boot-starter` | `BindableService`/`StreamObserver` |
| 消息队列 | `spring-kafka`/`amqp`/`rocketmq` | `@KafkaListener`/`@RabbitListener`/`@RocketMQMessageListener` |
| Feign / HTTP 客户端 | `openfeign`/`httpclient`/`okhttp`/`jersey-client`/`unirest`/`async-http-client` | `@FeignClient`/`RestTemplate`/`WebClient`/`OkHttpClient`/`HttpRequest`/`Client.target` |
| Quarkus | `io.quarkus:*` | `@QuarkusMain`/`quarkus.*` 配置/`Resteasy Reactive` |
| Micronaut | `io.micronaut:*` | `@Controller`(io.micronaut)/`micronaut.*` 配置 |

> 注意 `javax.*` vs `jakarta.*`（Spring Boot 3 / Jakarta EE 9+ 用 `jakarta`）会影响包名检索。

---

## 各框架高危面速查

### Spring / Spring Boot
- **Spring4Shell (CVE-2022-22965)**：`@RequestMapping` + POJO 参数绑定 + 特定部署（war/Tomcat、JDK9+），通过 `class.module.classLoader...` 写文件。查 Spring 版本与绑定参数。
- **SpEL 注入**：`@Value("#{...}")` 含用户输入、`SpelExpressionParser` 用户可控（见 `01`）。
- **Actuator 暴露**：`/actuator/env`、`/heapdump`、`/jolokia`、`/gateway`（Cloud Gateway SpEL CVE-2022-22947）。查 `management.endpoints.web.exposure.include=*`。
- **配置**：`@CrossOrigin` 过宽、CSRF 关闭、权限注解缺失。
- **不安全反序列化**：HTTP Invoker、RMI exporter。

### MyBatis
- `${}` 拼接 → SQLi（见 `01`）。重点查 `*Mapper.xml` 与注解 SQL 里的 `${}`，尤其 `ORDER BY`/`IN`/`LIKE`/动态表名。

### Struts2
- OGNL 注入系列：S2-045 (CVE-2017-5638, `Content-Type` 头)、S2-057 (CVE-2018-11776, namespace)、S2-016/032 等。先定版本，再看是否用受影响特性（动态方法调用、通配 action）。

### Shiro
- shiro-550（rememberMe 反序列化，默认/硬编码 AES key）、shiro-721（padding oracle）、认证绕过（`/;/`、`/.`、`/*` 路径与 Spring 匹配差异，CVE-2020-1957 等）。查 key、版本、URL 匹配配置（`anon`/`authc`）。

### Dubbo
- 多协议反序列化 RCE；泛化调用 `$invoke`；Provider 暴露面。查协议与版本。

### Servlet/JSP
- 直接 `request.getParameter` → sink，缺统一过滤；JSP 内联表达式 XSS；`web.xml` 安全约束缺失；文件上传 Servlet。

### Spring Security
- 配置型问题：`permitAll` 过宽、`csrf().disable()`、`antMatchers` 顺序错误导致越权、`@PreAuthorize` SpEL 写错形同虚设、`authenticated()` 漏配。

### 模板引擎 (Thymeleaf/FreeMarker/Velocity)
- SSTI：用户控制模板片段或表达式 → RCE。查是否把用户输入作为模板名/内容。

### GraphQL
- BOLA/BOPLA：Resolver 按 ID 查询对象但缺少归属/字段级授权。
- 资源消耗：查询深度、复杂度、批量 alias、introspection 未限制。
- 审计 `@QueryMapping`/`@MutationMapping`/`DataFetcher`，见 `09-api-security.md`。

### WebSocket / STOMP
- 握手阶段鉴权与消息级鉴权分离；只在 HTTP 握手鉴权但未校验每条订阅/发送目标。
- 用户控制 destination/topic 可能订阅他人消息。
- 审计 `@MessageMapping`、`ChannelInterceptor`、`SimpMessagingTemplate`。

### gRPC / RPC
- Proto 字段同样可能存在对象级/字段级越权、Mass Assignment、资源消耗。
- 审计 `BindableService` 实现、拦截器鉴权、metadata token 校验。

### 消息队列消费者
- MQ 消息、延迟任务、Webhook 入库数据都算外部 source。
- 检查消息签名/来源、幂等、防重放、反序列化、批量消费异常处理。

### HTTP 客户端 / Feign
- 出站调用是 SSRF、TLS 校验绕过、第三方 API 信任边界的主要位置。
- 审计 `RestTemplate`、`WebClient`、`FeignClient`、`OkHttpClient`、Java 11 `HttpClient`、Jersey `Client.target`、Unirest、AsyncHttpClient、Reactor Netty 的 URL 来源、跳转策略、代理配置和 TLS 配置。
- 若用户可控制 host/port 进入 `Socket`、Netty `Bootstrap.connect` 或其他非 HTTP 客户端，按非 HTTP SSRF/内网探测面处理。

---

## 国产中间件 / 管理后台（中文 Java 审计高频）

这类组件常**自带管理后台或开放接口**，最高频的问题是**默认凭证、未授权访问、暴露到公网**，往往直接通向 RCE。识别靠依赖坐标 + 配置文件 + 暴露端口/路径。**确认版本后交 `06-dependencies.md` 比对 CVE**。

| 组件 | 识别信号 | 高危面 |
|------|----------|--------|
| **Nacos** | `nacos-client`/`spring-cloud-starter-alibaba-nacos-*`、`bootstrap.yml` 里 `nacos`、端口 8848 | 未授权访问（`/nacos/v1/auth/users` 加管理员、`server.identity` 默认/缺失绕过 CVE-2021-29441）、默认口令 `nacos/nacos`、JWT 默认 `SecretKey`（`token.secret.key` 硬编码）、配置中心明文密钥 |
| **XXL-JOB** | `xxl-job-core`、`xxl-job-admin`、`xxl.job.executor.*` | Executor 未授权 RCE（`/run` 投递 GLUE 脚本/Bean，9999 端口）、admin 默认口令 `admin/123456`、`accessToken` 缺失/默认、Hessian 反序列化（旧版） |
| **若依 RuoYi / RuoYi-Plus / RuoYi-Cloud** | `ruoyi-*` 包、`com.ruoyi`、`/dev-api`、定时任务 `sysJob` | 定时任务 `invokeTarget` 反射执行任意 Bean 方法 RCE、SnakeYAML 注入（导入）、Druid 监控默认/未授权、Shiro/JWT 默认 key、`/swagger` 暴露、`/common/download/resource` 任意文件下载 |
| **Druid Monitor** | `druid-spring-boot-starter`、`/druid/index.html` | 监控页未授权（`StatViewServlet` 无 `loginUsername`）、默认 `admin/admin`、SQL 监控泄露明文 SQL/参数、Session 监控泄露会话 |
| **Spring Boot Admin** | `spring-boot-admin-starter-server`、`/applications` | 未授权访问、可触达被纳管实例的 Actuator → `/env`/`/jolokia` 改配置/SpEL RCE、Logfile 泄露 |
| **Apollo** | `apollo-client`、`apollo.meta` | Portal 默认 `apollo/admin`、Eureka/ConfigService 未授权读配置、配置含明文密钥 |
| **RocketMQ** | `rocketmq-client`、NameServer 9876 / Broker 10911 | NameServer 配置更新 RCE（CVE-2023-33246）、Console 未授权、Broker 公网暴露 |
| **Seata / Sentinel 控制台** | `seata-*`/`sentinel-dashboard` | 控制台默认 `sentinel/sentinel`、未授权、规则下发面 |

### 审计动作
```
grep -rniE 'nacos|xxl-?job|ruoyi|com\.ruoyi|druid|spring-boot-admin|apollo|rocketmq|seata|sentinel-dashboard'
grep -rniE 'token\.secret\.key|accessToken|loginUsername|loginPassword|StatViewServlet|invokeTarget'
grep -rniE 'nacos/nacos|admin/123456|admin/admin|apollo/admin|sentinel/sentinel'   # 默认口令痕迹
```
对每个命中：确认 (1) 是否暴露到不可信网络，(2) 是否改了默认口令/启用了鉴权（`accessToken`/`identity`/`loginUsername`），(3) 版本是否命中已知 CVE，(4) 管理面能否进一步到 RCE（XXL-JOB GLUE、RuoYi 定时任务、SBA→Actuator）。

> 这些大多属"配置 + 已知漏洞"复合问题：源码侧确认依赖与配置，运行时侧确认暴露面与默认口令。验证默认口令/未授权属敏感动作，须在授权范围内。

---

## 版本提取提示
- Spring Boot 版本常在 parent：`<parent><artifactId>spring-boot-starter-parent</artifactId><version>x.y.z`。
- 版本变量在 `<properties>` 或 `gradle.properties`/`libs.versions.toml`，需回溯。
- BOM 管理（`dependencyManagement`/`platform`）下，直接依赖可能不写版本，需看 BOM。
- 把识别出的"框架@版本"清单交给 `06-dependencies.md` 做 CVE 比对。
