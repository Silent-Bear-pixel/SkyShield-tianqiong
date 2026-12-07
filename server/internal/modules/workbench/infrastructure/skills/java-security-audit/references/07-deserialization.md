# 第七类：反序列化漏洞（专项）

反序列化是 Java 最高危的漏洞类别之一。本文件指导：**组件识别 → 漏洞函数定位 → gadget chain（利用链）追踪 → 验证 → 报告**。

---

## 7.1 识别反序列化组件与漏洞函数（Sink）

| 组件 | 危险函数 / 触发点 | 备注 |
|------|-------------------|------|
| **JDK 原生** | `ObjectInputStream.readObject()`、`readUnshared()`、`readResolve` | 最经典；任何把用户字节流传入即危险 |
| **Fastjson** | `JSON.parse(str)`、`JSON.parseObject(str)`、`parseObject(str, Class)` | autoType 开启或版本绕过即可 RCE |
| **Fastjson2** | `JSON.parseObject`、`JSONObject.parseObject` | 核对小版本绕过 |
| **Jackson** | `readValue` + `enableDefaultTyping()` / `@JsonTypeInfo(use=Id.CLASS)` | 需多态 + 危险类在类路径 |
| **XStream** | `xstream.fromXML(xml)` | 默认不安全 |
| **SnakeYAML** | `new Yaml().load(str)`、`loadAs` | 无 `SafeConstructor` 时可 RCE |
| **Hessian / Burlap** | `HessianInput.readObject()`、`Hessian2Input` | Dubbo 等用 |
| **Kryo** | `kryo.readObject` / `readClassAndObject` | 注册策略影响 |
| **Java Beans** | `XMLDecoder.readObject()` | XML 形式 RCE，极危险 |
| **ObjectMessage (JMS)** | `getObject()` | 消息队列 |
| **RMI / JMX / JNDI** | RMI registry、`JNDI lookup`、JMXMP | 配合 LDAP/RMI 远程类加载 |
| **Spring** | `RemoteInvocationSerializingExporter`、HTTP Invoker | 远程调用 |
| **Apache Dubbo** | Hessian/Java/Kryo/fastjson 等多种序列化协议 | 协议可切 |
| **Shiro** | `rememberMe` Cookie → AES 解密 → `readObject`（shiro-550） | 默认/硬编码 key |

**检索正则：**
```
readObject\s*\(|readUnshared\s*\(|readResolve
ObjectInputStream|XMLDecoder|HessianInput|Hessian2Input
JSON\.parse(Object)?\s*\(|enableDefaultTyping|@JsonTypeInfo
fromXML\s*\(|new Yaml\(\)|\.load\s*\(
rememberMe|CookieRememberMeManager|setCipherKey
JndiTemplate|InitialContext|lookup\s*\(
```

---

## 7.2 判定输入是否用户可控（Source）

反序列化要可利用，字节流/字符串须用户可控。常见入口：
- HTTP body（`@RequestBody`、`request.getInputStream`、Base64 参数、Cookie 如 Shiro `rememberMe`）。
- 文件上传内容、ZIP/JAR 条目。
- 消息队列、RPC 调用、RMI/JNDI 远程数据。
- 缓存/Session 存储（Redis/Memcached 存对象，若可写入即危险）。

---

## 7.3 Gadget Chain（利用链）追踪

光有 `readObject` 不够，需类路径上存在可串联的 **gadget**。追踪步骤：

1. **确认序列化入口**：哪个 sink、什么协议、key 是否已知（Shiro AES key）。
2. **盘点类路径依赖**：哪些库在 runtime（见 `06`）。匹配已知 gadget 来源：
   - **commons-collections 3.1–3.2.1 / 4.0** → CC1–CC7（`TransformedMap`/`LazyMap`/`InvokerTransformer`/`InstantiateTransformer`）。
   - **commons-beanutils** → CB1（`BeanComparator`）。
   - **commons-collections4** → CC2/CC4（`TemplatesImpl` + `PriorityQueue`）。
   - **groovy** → Groovy1。
   - **spring-core / spring-beans** → Spring1/Spring2。
   - **rome** → ROME（`ToStringBean`/`EqualsBean`）。
   - **c3p0 / mysql-connector** → JNDI/本地类加载链、JDBC 反序列化（`MysqlConnection`、CVE）。
   - **TemplatesImpl** 系（`com.sun.org.apache.xalan...TemplatesImpl`）→ 加载恶意字节码，几乎所有链的"执行末端"。
   - **JNDI 注入链**（fastjson/jackson + `JdbcRowSetImpl`/`BasicDataSource`/`com.sun.rowset` → RMI/LDAP 远程加载）。
3. **选择匹配链**：依据可用库与版本，确定 ysoserial（或等价）中的对应 payload 名（如 `CommonsCollections5`、`CommonsBeanutils1`、`Jdk7u21`、`Groovy1`、`Spring1`）。
4. **写清链路**：从入口反序列化 → 触发的 `readObject`/`hashCode`/`equals`/`toString`/`compare` → 中间 Transformer/动态代理 → 最终 `InvokerTransformer`/`TemplatesImpl`/`Runtime.exec`/JNDI lookup → 命令执行/远程类加载。

> 当依赖里无现成 gadget，但存在 fastjson/jackson autoType + 出网，可走 **JNDI 注入**（`JdbcRowSetImpl` + 攻击者 RMI/LDAP，注意目标 JDK 版本对 `trustURLCodebase` 的限制；高版本 JDK 需本地 factory 链或 `BasicDataSource`/`groovy`/`EL` 本地链）。

---

## 7.4 框架专项

### Shiro (shiro-550, CVE-2016-4437)
- 入口：`rememberMe` Cookie → Base64 解码 → AES-CBC 解密（key 默认 `kPH+bIxk5D2deZiIxcaaaA==` 或硬编码）→ `ObjectInputStream.readObject`。
- 审计：`CookieRememberMeManager`、`setCipherKey`、是否用默认/硬编码 key、是否升级（1.2.5+ 默认 key 仍可能被硬编码沿用；1.4.2 改 GCM）。
- 利用前提：拿到正确 AES key + 类路径有 gadget（CC/CB 等）。
- 另有 shiro-721（CVE-2019-12422，CBC padding oracle，无需 key 但需有效 rememberMe）。

### Fastjson / Fastjson2

入口：`JSON.parse(str)` / `JSON.parseObject(str)` / `parseObject(str, Class)` / `JSON.parseObject(str, Feature.SupportAutoType)`，通过 `@type` 指定恶意类。可控字符串来自 HTTP body、参数、Cookie、MQ、配置等。

**审计两件事**：(1) 是否把用户可控 JSON 交给 `parse/parseObject`；(2) **确切版本**（pom/jar 内 `pom.properties`）落在哪个区间、`autoType` 与 `safeMode` 的开启状态。

#### Fastjson 版本绕过速查

| 版本区间 | autoType 默认 | 绕过要点 | 关键利用类 |
|----------|---------------|----------|------------|
| ≤ 1.2.24 | 无限制 | 直接 `@type` 指定任意类，无黑名单 | `JdbcRowSetImpl`(JNDI)、`TemplatesImpl`(需 `Feature.SupportNonPublicField`) |
| 1.2.25–1.2.41 | 默认关，可 `SupportAutoType` 开 | 类名加 `L...;` 前后缀绕过 checkAutoType；缓存绕过 | `com.sun.rowset.JdbcRowSetImpl` |
| 1.2.42 | — | 双写 `LL...;;` / 去前后缀绕过当版黑名单 | 同上 |
| 1.2.43–1.2.47 | — | `[` 数组绕过、`Class` 缓存绕过（**1.2.47 通杀、不需开 autoType**，CVE-2017-18349 后续） | `JdbcRowSetImpl`、`TemplatesImpl` |
| 1.2.48–1.2.68 | 黑名单不断加 | mappings 缓存绕过；**期望类(expectClass)绕过**：以白名单基类为 expectClass 绕过检查 | 见下方 1.2.68+ |
| **1.2.68 引入 `safeMode`** | safeMode 关时仍可打 | **`AutoCloseable` 通杀**：`@type` 指定 `AutoCloseable` 的恶意子类作 expectClass 绕过 | `java.lang.AutoCloseable` 派生链 |
| 1.2.69–1.2.80 | — | 异常类链：`Throwable`/`Exception` 子类作 expectClass；`java.lang.Runnable`/`Closeable` 等期望类绕过 | 各 expectClass 派生 gadget |
| ≤ 1.2.83（含 1.2.80/1.2.81/1.2.82） | — | charsetName / BCEL / 其他 `@type` 二次绕过持续披露；**< 1.2.83 一律重点查** | 随披露更新 |
| **Fastjson2（1.2.x→2.x）** | autoType 默认关 | 仍有历史 autoType/期望类绕过小版本；`AutoTypeBeforeHandler`、`@type` + `JSONReader.Feature.SupportAutoType` | 核对确切小版本 |

#### safeMode 是否真的有效（审计判定，对接 11 类）

`safeMode` 是 1.2.68+ 的根本缓解（**完全禁用 autoType**，黑白名单都不走）。但常见"半开"导致仍可绕过：

- **仅全局未开**：`ParserConfig.getGlobalInstance().setSafeMode(true)` 没调用，或只在部分自建 `ParserConfig`/`JSONReader` 实例上开，其他入口仍可 autoType。
- **JVM 参数方式**（`-Dfastjson.parser.safeMode=true` / `fastjson2.parser.safeMode`）未在生产启动项里真正设置。
- 开了 `SupportAutoType` Feature 抵消 safeMode。
- 升级了版本但 **autoType 仍被业务显式打开**（多态业务依赖）→ 等于没升级。

> 审计动作：`grep -nE 'setSafeMode|SupportAutoType|setAutoTypeSupport|AutoTypeBeforeHandler|fastjson.*safeMode|parser\.autoTypeSupport'`，确认 safeMode 是否**全局**开启、autoType 是否被显式打开。只要 autoType 可达且版本 < 1.2.83，默认按"可绕过/高危"处理，除非 safeMode 全局开且无显式 autoType。

#### 常用利用类（按出网/本地链区分）
- 出网 JNDI：`com.sun.rowset.JdbcRowSetImpl`（+ 攻击者 RMI/LDAP，注意 JDK `trustURLCodebase` 限制）。
- 本地链（不出网）：`TemplatesImpl`（需 `SupportNonPublicField`）、`org.apache.commons.*`、`com.alibaba.druid.pool.*`、`BasicDataSource`、`groovy`、EL 本地链。

### Dubbo
- 多协议（dubbo/hessian2/java/kryo/fastjson）反序列化；Telnet/HTTP/Provider 入口。
- 审计提供者端反序列化处理与泛化调用 `$invoke`。

### Jackson
- 触发条件：`ObjectMapper.enableDefaultTyping()`（旧）/ `activateDefaultTyping(...)`，或字段为 `Object`/接口/抽象类 + `@JsonTypeInfo(use=Id.CLASS|MINIMAL_CLASS)`，使 JSON 中的类型标识（`"@class"` / 数组首元素类名）可控。
- Jackson 历史是"黑名单打地鼠"，每个 CVE 封一批类。常用可达链（取决于类路径）：`com.mchange.v2.c3p0`（c3p0 JNDI/`WrapperConnectionPoolDataSource`）、`org.apache.commons.dbcp2.BasicDataSource`(+BCEL)、`com.zaxxer.hikari.HikariDataSource`/`HikariConfig`、`org.springframework.context.support.*`(SpEL/ClassPathXml)、`ehcache`/`logback` JNDI、各类 `JdbcRowSetImpl` JNDI 链。
- **防护绕过判定**：用了 `PolymorphicTypeValidator`(PTV) 不等于安全——若 `allowIfBaseType(Object.class)` 或允许 `java.*`/宽包前缀，等于白名单形同虚设；`BasicPolymorphicTypeValidator` 只按基类放行也可能被同基类 gadget 绕过。审计要看 PTV 白名单是否**收敛到具体业务类**。
- 审计：`grep -nE 'enableDefaultTyping|activateDefaultTyping|@JsonTypeInfo|JsonTypeInfo\.|PolymorphicTypeValidator|allowIfBaseType|allowIfSubType'`。

### XMLDecoder
- `new XMLDecoder(stream).readObject()` 直接可在 XML 中写 `Runtime.exec`，无需额外 gadget，极危险（常见于老 WebLogic、自研接口）。

### WebLogic / 其他中间件
- T3/IIOP 协议反序列化（若审计涉及）。属运行环境，源码侧关注是否暴露相关端口/接口。

### Hessian / Hessian2（Dubbo、Spring、Caucho 常用）
- 入口：`HessianInput.readObject()`、`Hessian2Input.readObject()`、Dubbo `hessian2` 协议、Spring `HessianServiceExporter`。
- 不依赖 JDK 原生 `readObject`，有**独立 gadget 体系**：`Rome`(`ToStringBean`/`EqualsBean`)、`XBean`(`org.apache.xbean.naming.context`)、`Resin`(`com.caucho.naming.QName`)、`SpringPartiallyComparableAdvisorHolder`/`SpringAbstractBeanFactoryPointcutAdvisor`、`SignedObject`(二次反序列化套娃绕过白名单)。
- 防护绕过：Hessian 黑名单（`SerializerFactory.setAllowNonSerializable` 等）常不全；`SignedObject` 嵌套可把被禁链包到二次反序列化里绕过单层过滤。

### SnakeYAML
- 入口：`new Yaml().load(str)` / `loadAs`，无 `SafeConstructor` 时可实例化任意类。
- 经典链：`!!javax.script.ScriptEngineManager [[!!java.net.URL [...]]]` → SPI 远程加载攻击者 jar 执行（CVE-2022-1471）。
- 防护绕过判定：只有 `new Yaml(new SafeConstructor())` 才安全；`new Yaml(new Constructor(SomeType.class))` 仍可能被指定类型构造绕过；版本升级到 2.x 默认 SafeConstructor 但若显式换回 Constructor 仍危险。

### XStream
- 入口：`xstream.fromXML(xml)`。默认安全策略弱，历史 CVE-2021-39139 等一长串 RCE。
- 链：`ImageIO`/`EventHandler` 动态代理、`java.util.PriorityQueue`+`TemplatesImpl`、各类 JNDI 链。
- 防护绕过判定：黑名单模式（`denyTypes`）必然滞后；只有 `addPermission(NoTypePermission.NONE)` + 显式白名单才算有效；`AnyTypePermission` = 全开。

### Kryo
- 入口：`kryo.readObject` / `readClassAndObject`。
- 风险取决注册策略：`setRegistrationRequired(false)` 允许任意类 → 可达 gadget；`true` + 显式注册白名单才安全。

---

## 7.5 组件 gadget 链与"已加防护能否绕过"速查

审计反序列化时，**发现入口只是第一步**；还要判断"类路径上有没有可用链"和"代码里加的防护是否真有效"。下表汇总主流组件的可用链与防护绕过判定，配合 11-bypass-analysis.md 使用。

| 组件 | 触发函数 | 防护写法 | 防护是否可绕过 / 判定要点 |
|------|----------|----------|---------------------------|
| JDK 原生 | `ObjectInputStream.readObject` | `ObjectInputFilter`/JEP290、`jdk.serialFilter` | 黑名单模式只封已知 gadget 包名→不全可绕；只有白名单(`maxdepth`/`!*` 兜底拒绝)才稳。`SignedObject`/嵌套可绕单层 filter |
| Fastjson | `parseObject`/`parse` | `safeMode`、关 autoType | 见 7.4：safeMode 须**全局**开；半开/显式开 autoType/版本<1.2.83 默认按可绕过 |
| Jackson | `enableDefaultTyping`/`@JsonTypeInfo` | `PolymorphicTypeValidator` | PTV 放行 `Object.class`/`java.*`/宽前缀 = 形同虚设；须收敛到具体业务类 |
| XStream | `fromXML` | `addPermission`+白名单 | 黑名单/`denyTypes` 滞后可绕；`AnyTypePermission`=全开 |
| SnakeYAML | `Yaml().load` | `SafeConstructor` | 仅 SafeConstructor 安全；`Constructor(type)` 仍可能被绕；显式换回 Constructor=危险 |
| Hessian2 | `Hessian2Input.readObject` | 黑名单 | 黑名单不全；`SignedObject` 二次反序列化套娃绕过 |
| Kryo | `readClassAndObject` | `setRegistrationRequired(true)`+注册白名单 | `false`=任意类可达 |
| commons-collections | （作 gadget 库，非入口） | 类路径剔除旧版 | 仅库存在且**有反序列化入口**才高危；无入口降级（见 06/11） |

> 通用结论：**反序列化的黑名单(含 ObjectInputFilter 黑名单、组件自带 denyList)默认按"可绕过"处理**；只有"完全禁用动态类型 / 白名单收敛到具体业务类 / 改用 JSON-only 等数据格式"才算有效防护。判定后在报告"绕过分析"字段写清依据。

---

## 7.6 验证（无损优先）

- **探测可达性**：先用畸形/超大对象观察是否进入反序列化（异常类型、耗时）。
- **无损命令**：用 `id`/`whoami`/`hostname`，或 **DNSLog/HTTP 回连**（`ping`/`curl` 受控域名）证明 RCE，**不执行破坏性命令**。
- **JNDI 链**：用受控的 RMI/LDAP 服务器 + 仅做回连验证的 factory，避免在他人资产留后门。
- 工具：ysoserial 生成 payload（注明所用链名与库版本），通过对应入口投递；Shiro 用工具计算 key 后封装。
- 完整记录：请求报文（含 Cookie/body 的 Base64 payload，可截断展示）、回连证据（DNSLog 记录 / 命令回显）、响应报文。

> ⚠️ 反序列化验证风险高，**必须授权**。优先 **DNSLog/HTTP 只读外带** 或 `id`/`whoami` 等等价只读回显证明执行链；**不**写文件、**不**改数据、不反弹生产 shell。`ysoserial` 等 payload 选用无害命令（如 `curl http://<token>.dnslog` / `whoami`），禁止破坏性参数。

---

## 7.7 修复建议
- **禁用/隔离危险反序列化**：避免对不可信数据 `readObject`；改用 JSON/Protobuf 等数据-only 格式。
- **白名单**：`ObjectInputFilter`（JEP 290，JDK 9+，或 8u121+ `jdk.serialFilter`）限定可反序列化类。
- **组件级**：
  - Fastjson：升级至最新、关闭 autoType、用 `safeMode`。
  - Jackson：禁用 `enableDefaultTyping`，用 `activateDefaultTyping` + `PolymorphicTypeValidator` 白名单。
  - XStream：配置 `addPermission` 白名单。
  - SnakeYAML：用 `new Yaml(new SafeConstructor())`。
  - Shiro：升级、强制随机 key、禁用 rememberMe 或加额外校验。
- **移除 gadget 库**：类路径剔除不必要的 commons-collections 旧版等。
- **网络层**：禁出网/JNDI 远程加载（`com.sun.jndi.*.object.trustURLCodebase=false`），最小化 RPC 暴露。

---

## 7.8 报告要点（本类强制）
反序列化条目除通用 7 字段外，**利用链字段必填**，写清：
入口 sink → 协议/key 条件 → 所用 gadget 链（库@版本）→ 触发执行末端 → 验证证据。
PoC 同时给 HTTP 报文与 curl；payload 过长可注明生成命令（如 `ysoserial CommonsCollections5 'cmd'`）并展示截断后的报文。
