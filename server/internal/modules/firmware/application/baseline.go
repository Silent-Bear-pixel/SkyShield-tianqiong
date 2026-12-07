package application

// Mappings are deliberately thematic. They do not invent licensed clause text
// or turn a static observation into a product conformity assessment.
type Check struct {
	ID                  string   `json:"id"`
	Category            string   `json:"category"`
	Title               string   `json:"title"`
	EvidenceRequirement string   `json:"evidenceRequirement"`
	Mappings            []string `json:"mappings"`
}

var Baseline = []Check{
	{"HW-01", "硬件接口安全", "UART/串口控制台", "启动参数、inittab/getty 与认证配置；物理可访问性待验证", nil},
	{"HW-02", "硬件接口安全", "JTAG/SWD/SPI/I2C/GPIO 调试与访问控制", "设备树与初始化代码；熔丝、焊盘和外部存储保护待实机验证", nil},
	{"OS-01", "操作系统与系统配置安全", "内核版本及安全配置", "内核配置、版本出处、启动参数；不得读取分析宿主机 /proc 作为固件证据", nil},
	{"OS-02", "操作系统与系统配置安全", "文件权限与启动服务", "原始文件系统 uid/gid/mode、SUID/SGID、挂载选项及启动脚本；解包后宿主权限不能代替原始权限", nil},
	{"OS-03", "操作系统与系统配置安全", "系统账号和权限", "passwd/shadow、sudo 与远程登录配置；报告和对话可展示凭证原文，区分明文与哈希并标明证据来源", nil},
	{"SECRET-01", "敏感信息泄露", "凭证、私钥与敏感配置", "实际文件、偏移/行号及用途；报告和对话可展示凭证原文，不强制脱敏，关键词命中需复核上下文和有效性，未验证须注明", nil},
	{"SECRET-02", "敏感信息泄露", "日志、备份和调试数据", "历史文件、数据库、符号及日志的真实敏感内容", nil},
	{"NET-01", "网络通信安全", "协议加密与 TLS 校验", "协议配置及证书/主机名验证调用路径，端口不能单独证明加密状态", nil},
	{"NET-02", "网络通信安全", "网络服务暴露与配置", "服务启动条件、绑定地址、认证和配置；不能声称已观测开放端口", nil},
	{"NET-03", "网络通信安全", "数据帧解析和缓冲区边界", "帧输入→长度解析→整数运算→缓冲区分配/复制的调用链和边界检查", nil},
	{"WIFI-01", "网络通信安全", "Wi-Fi 加密、WPS 与管理帧保护", "hostapd/wpa_supplicant 配置及生效条件", nil},
	{"BLE-01", "网络通信安全", "BLE 配对、加密与 GATT 授权", "BLE 栈配置和读写授权路径；实际协商状态待验证", nil},
	{"RADIO-01", "网络通信安全", "其他无线协议与帧处理", "Zigbee/Z-Wave/LoRa 等密钥、重放保护和帧边界检查", nil},
	{"WEB-01", "Web 服务安全", "命令注入", "HTTP 参数→过滤/转义→命令执行的可达路径", nil},
	{"WEB-02", "Web 服务安全", "目录遍历", "路径拼接、规范化与根目录限制的完整上下文", nil},
	{"WEB-03", "Web 服务安全", "任意文件读取/下载", "读取、导出、备份路由的路径限制与授权检查", nil},
	{"WEB-04", "Web 服务安全", "认证绕过", "路由分发、认证中间件和绕过分支的代码证据", nil},
	{"WEB-05", "Web 服务安全", "越权访问", "主体、资源、操作、权限校验和可信身份来源", nil},
	{"WEB-06", "Web 服务安全", "缓冲区溢出", "HTTP/CGI 输入长度、目标容量、复制边界及编译加固", nil},
	{"AUTH-01", "认证与授权机制", "默认凭据及身份认证", "凭据初始化、重置和认证路径；字符串存在不足以证明可登录", nil},
	{"AUTH-02", "认证与授权机制", "权限与会话管理", "ACL/RBAC、会话随机性、超时、Cookie 及对象级授权", nil},
	{"CRYPTO-01", "加密与密码学安全", "算法和协议参数", "实际调用及用途，区分非安全校验与密码学用途", nil},
	{"CRYPTO-02", "加密与密码学安全", "密钥、随机数与证书", "密钥存储/派生、随机数来源、证书解析和验证路径", nil},
	{"OTA-01", "更新机制安全", "防降级", "受保护版本状态、版本比较及所有更新入口；A/B 回滚不等于任意降级", nil},
	{"OTA-02", "更新机制安全", "升级包完整性校验", "写入前校验、覆盖范围及失败分支；CRC/哈希不证明发布者真实性", nil},
	{"OTA-03", "更新机制安全", "数字真实性校验", "签名算法、信任根、签名覆盖范围与验证失败处理", nil},
	{"BIN-01", "二进制漏洞挖掘", "编译加固", "ELF 头、段、导入符号；缺少保护不等于存在可利用漏洞", nil},
	{"BIN-02", "二进制漏洞挖掘", "内存与整数安全", "栈/堆边界、整数溢出、释放后使用、重复释放、格式化字符串及可达性", nil},
	{"BIN-03", "二进制漏洞挖掘", "组件与已知漏洞", "SBOM、版本识别证据、CVE 数据库时间及补丁/可达性复核", nil},
	{"LOGIC-01", "业务逻辑安全", "状态、重放与业务授权", "状态转换、身份来源、重放保护、采集/控制操作与业务不变量", nil},
	{"LIFECYCLE-01", "合规补充", "产品适用性与漏洞处理义务", "产品用途、无线/个人数据/支付适用性、支持期和漏洞处理流程；固件不能单独验证", nil},
}

func init() {
	for i := range Baseline {
		Baseline[i].Mappings = []string{"ETSI EN 303 645（主题映射，待条款复核）", "NISTIR 8259A（能力映射）", "EN 18031-1:2024（网络保护；适用性待确认）", "CRA (EU) 2024/2847 Annex I（主题映射）"}
		if oneOf(Baseline[i].Category, "敏感信息泄露", "认证与授权机制", "加密与密码学安全", "业务逻辑安全") {
			Baseline[i].Mappings = append(Baseline[i].Mappings, "EN 18031-2:2024（数据/隐私保护；适用性待确认）", "EN 18031-3:2024（防欺诈；支付功能适用性待确认）")
		}
	}
}
func KnownCheck(id string) bool {
	for _, c := range Baseline {
		if c.ID == id {
			return true
		}
	}
	return false
}
