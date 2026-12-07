# 第六类：第三方依赖与已知 CVE

目标：列出项目引用的第三方库及**确切版本**，比对已知 CVE，评估使用方式是否触达漏洞代码路径。

---

## 6.1 提取依赖清单

**用 Read/Grep，不要臆测版本。**

| 构建系统 | 文件 | 提取重点 |
|----------|------|----------|
| Maven | `pom.xml`、`pom.xml` 的 `<dependencyManagement>`、父 POM、`<properties>` 里的版本变量 | `groupId:artifactId:version`，注意 `${xxx.version}` 要回溯到 properties |
| Gradle | `build.gradle` / `build.gradle.kts`、`gradle.properties`、`libs.versions.toml` | `implementation`/`api`/`compile` 坐标 |
| 锁文件 | `gradle.lockfile`、`pom` 的 `dependency:tree` 输出 | 传递依赖的最终版本 |
| 直接 jar | `lib/*.jar`、`WEB-INF/lib/*.jar` | 从文件名读版本 |

**传递依赖**常是真正引入漏洞的来源（如某库间接带入老版本 fastjson/log4j）。若有条件，建议用户运行 `mvn dependency:tree` 或 `gradle dependencies` 提供完整树；否则基于直接依赖分析并标注"传递依赖未完全解析"。

---

## 6.2 高危组件 CVE 速查（常见 Java 库）

> 以项目中**确切版本**为准核对。下表为高频重点，非穷尽。判定"是否受影响"必须结合版本区间 + 是否实际调用易受攻击的功能。

| 组件 | 代表性高危 CVE | 关注点 |
|------|----------------|--------|
| **Fastjson** | 1.2.24/1.2.47/≤1.2.68/1.2.80 系列 autoType 绕过 RCE | 见 `07`；任意版本 < 1.2.83 都要重点查，autoType 链不断更新 |
| **Fastjson2** | 部分 autoType/绕过历史问题 | 核对小版本 |
| **Log4j2** | CVE-2021-44228 (Log4Shell, 2.0–2.14.1)、CVE-2021-45046、CVE-2021-45105、CVE-2021-44832 | 是否记录用户可控数据；`${jndi:}`；版本 ≥2.17.1 修复主线 |
| **Log4j 1.x** | CVE-2019-17571 (SocketServer 反序列化)、CVE-2021-4104 (JMSAppender) | 1.x 已 EOL |
| **Logback** | CVE-2021-42550 (JNDI, <1.2.9) | 配置可控场景 |
| **Jackson-databind** | 大量多态反序列化 CVE（2.x 多个 < 2.9.10.x / <2.10） | `enableDefaultTyping`/`@JsonTypeInfo` + 危险类 |
| **XStream** | CVE-2021-39139 等多个 RCE | 默认黑名单不足，需白名单 |
| **SnakeYAML** | CVE-2022-1471 (`Yaml().load` 任意构造) | 未用 SafeConstructor |
| **Apache Commons Collections** | 3.1–3.2.1 / 4.0 反序列化 gadget (CC1-7) | 类路径存在即可能被利用 |
| **Apache Struts2** | S2-045/046 (CVE-2017-5638)、S2-057 (CVE-2018-11776)、S2-016 等 OGNL RCE | 版本 + 是否用受影响特性 |
| **Apache Shiro** | CVE-2016-4437 (rememberMe 反序列化, shiro-550)、CVE-2020-1957/11989/13933 等认证绕过 | 默认/硬编码 AES key；`/;/` 路径绕过 |
| **Spring** | Spring4Shell (CVE-2022-22965)、Spring Cloud Gateway (CVE-2022-22947 SpEL)、Spring Cloud Function (CVE-2022-22963)、Spring Security 各类绕过 | 版本 + 部署形态 |
| **Apache Dubbo** | 多个反序列化 RCE (CVE-2019-17564 http, 2020/2021 系列) | 协议与版本 |
| **Apache Commons Text** | CVE-2022-42889 (Text4Shell, 1.5–1.9) | `StringSubstitutor` 插值 |
| **Apache Commons FileUpload** | DoS / 反序列化历史问题 | 上传场景 |
| **Netty** | 若干 DoS / 请求走私 | 版本 |
| **FastXML / Woodstox / dom4j** | XXE 相关 | 解析配置 |
| **H2 Database** | CVE-2021-42392/CVE-2022-23221 (JNDI RCE) | console/连接参数可控 |
| **Apache Tomcat** | CVE-2020-1938 (Ghostcat, AJP)、CVE-2017-12615 (PUT)、请求走私 | 容器版本与连接器配置 |
| **MyBatis** | 自身较少，但 `${}` 用法导致 SQLi（见 `01`） | 用法问题非组件 CVE |
| **Thymeleaf** | 模板注入历史问题（表达式可控时 SSTI） | 用户控制模板片段 |
| **groovy** | 脚本执行面 | `Eval`/`GroovyShell` 用户可控 |
| **OkHttp/HttpClient** | SSRF 取决用法（见 `04`） | 用法问题 |

---

## 6.3 评估"使用方式安全性"

光有易受攻击版本不等于可利用，要判断**漏洞代码路径是否可达**：

1. **是否引入到运行时**（compile/runtime scope，而非仅 test/provided）。
2. **是否实际调用**了触发漏洞的 API（如 Log4Shell 需记录用户可控字符串；fastjson 需 parse 用户数据；CC 需有反序列化入口）。
3. **输入是否用户可控** 且能到达该 API。
4. **是否有缓解配置**（如关闭 autoType、`log4j2.formatMsgNoLookups=true`、WAF）。

输出每个受影响依赖：`组件@版本` → 命中 CVE → 是否可达（高/中/低）→ 触发条件 → 建议版本。

---

## 6.4 供应链与构建配置风险

依赖 CVE 之外，还要检查**依赖来源、构建脚本、插件、私服和产物发布链路**。

### 高危模式
- Maven/Gradle 仓库使用 HTTP、未知第三方仓库、仓库顺序导致 dependency confusion。
- 依赖版本使用范围版本、`LATEST`、`RELEASE`、动态版本 `1.+`。
- Gradle/Maven 插件版本不固定或来自不可信源；构建脚本执行远程脚本。
- 私服凭证、发布 token、签名密钥写入 `settings.xml`、`gradle.properties`、CI 配置。
- lockfile/SBOM 缺失，无法确认传递依赖最终版本。
- Docker/CI 中拉取不固定 tag，如 `latest`。

### 审计动作
```
grep -nE '<repositories>|<pluginRepositories>|http://|LATEST|RELEASE|\[.*,\)|<version>\s*\$\{'
grep -nE 'mavenCentral|jcenter|jitpack|plugins|classpath|apply from:|1\.\+|latest.release|changing\s*='
grep -nE 'settings\.xml|gradle\.properties|NEXUS|ARTIFACTORY|MAVEN_TOKEN|GPG|SIGNING|PUBLISH'
grep -nE 'FROM .*:latest|image: .*:latest|curl .*sh|wget .*sh'
```

### 判定
- 未固定版本/来源不可信通常列为中低风险；能影响生产构建或发布凭证泄露时升高。
- 仅本地开发私服且无生产构建影响，可作为加固项。

### 修复
- 固定版本与插件版本；使用可信仓库并强制 HTTPS。
- 启用 Gradle/Maven lockfile、SBOM（CycloneDX/SPDX）、依赖校验 hash/signature。
- CI/CD 密钥走 Secret 管理，不写入仓库。
- 私服配置防 dependency confusion：内部坐标命名规范、仓库优先级、阻断未知 group。

---

## 6.5 正则 / 检索

```
# 版本变量回溯
<properties>[\s\S]*?</properties>
\$\{.*\.version\}

# 高危坐标
fastjson|jackson-databind|log4j|logback|commons-collections|xstream|snakeyaml|struts2?|shiro|dubbo|commons-text|h2|groovy

# 危险用法（结合具体类）
JSON\.parse|enableDefaultTyping|fromXML|Yaml\(\)\.load|StringSubstitutor
```

---

## 6.6 修复建议通用模式
- 升级到官方修复版本（给出具体目标版本）。
- 无法升级时：移除受影响功能 / 加缓解配置 / 类路径移除 gadget 库 / WAF 规则。
- 建立 SCA（Software Composition Analysis）流程：集成 `dependency-check`、`Trivy`、`Snyk` 等持续监控。
- 固定依赖/插件/镜像版本，避免范围依赖和 `latest` 引入意外版本。
- 输出 SBOM，构建时校验依赖来源、签名和 hash。

> 注：CVE 状态随时间更新。审计时若可联网，应核对最新 NVD/厂商公告确认版本区间与修复版本；离线时基于上述速查并标注"需联网核实最新 CVE"。
