package application

import (
	"encoding/json"
	"fmt"
	"strings"
)

// These are input surfaces, not chipset or file-format assumptions. Every audit
// must establish applicability, then follow actual parsers rather than stopping
// at a dangerous-function or protocol-string match.
type MemorySurface struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Focus    string   `json:"focus"`
	CheckIDs []string `json:"checkIds"`
}

var MemorySurfaces = []MemorySurface{
	{"wifi", "Wi-Fi 帧处理", "接收/分发入口；管理帧（认证、关联/重关联、探测、Action）、数据帧、IE/TLV、分片重组；逐类说明覆盖与缺口", []string{"NET-03", "BIN-02", "WIFI-01"}},
	{"ble", "BLE / 蓝牙输入", "HCI、L2CAP、ATT/GATT 长度、分片重组及回调", []string{"NET-03", "BIN-02", "BLE-01"}},
	{"radio", "其他无线协议", "Zigbee、Z-Wave、LoRa 及私有射频帧的分发、长度与复制", []string{"NET-03", "BIN-02", "RADIO-01"}},
	{"network", "网络协议与客户端", "TCP/UDP、DNS/DHCP、MQTT/CoAP/TLS 等输入及响应解析；不能只检查服务器", []string{"NET-03", "BIN-02"}},
	{"web", "Web / HTTP 输入", "HTTP/CGI 路由、URL/header/body、Content-Length、解码/解压后长度及目标容量", []string{"WEB-06", "BIN-02"}},
	{"ota", "OTA / 文件解析", "升级包、配置导入、压缩/镜像头、分区大小及长度算术；签名校验不能代替解析器边界检查", []string{"BIN-02", "OTA-02"}},
	{"local", "本地与硬件输入", "串口/AT/CLI/IPC/USB 等输入、参数数量、字符串终止及复制", []string{"BIN-02", "HW-01"}},
	{"binary", "二进制内存安全", "反向追踪内存写入、栈/堆容量、整数截断/符号/溢出、释放后使用/重复释放、格式化字符串；含内联拷贝", []string{"BIN-02"}},
}

type MemoryTrace struct {
	Source      string   `json:"source"`
	Length      string   `json:"length"`
	Capacity    string   `json:"capacity"`
	Sink        string   `json:"sink"`
	Bounds      string   `json:"bounds"`
	Arithmetic  string   `json:"arithmetic"`
	Lifetime    string   `json:"lifetime"`
	Verdict     string   `json:"verdict"` // risk / bounded / unknown (only this path)
	EvidenceIDs []string `json:"evidenceIds"`
}

type MemoryReview struct {
	SurfaceID   string        `json:"surfaceId"`
	Status      string        `json:"status"` // analyzed / blocked / not_applicable
	Coverage    string        `json:"coverage"`
	Reason      string        `json:"reason"`
	Attempts    string        `json:"attempts"`
	Limitations string        `json:"limitations"`
	EvidenceIDs []string      `json:"evidenceIds"`
	Traces      []MemoryTrace `json:"traces"`
}

func memorySurface(id string) *MemorySurface {
	for i := range MemorySurfaces {
		if MemorySurfaces[i].ID == id {
			return &MemorySurfaces[i]
		}
	}
	return nil
}

func (r MemoryReview) Validate() error {
	if memorySurface(r.SurfaceID) == nil || !oneOf(r.Status, "analyzed", "blocked", "not_applicable") {
		return ErrInvalid
	}
	for _, v := range []string{r.Coverage, r.Reason, r.Attempts, r.Limitations} {
		if strings.TrimSpace(v) == "" || !ValidText(v, 8000) {
			return fmt.Errorf("必须填写实际覆盖、依据、已尝试操作和未覆盖路径；不能把未检查写成不适用")
		}
	}
	if r.SurfaceID == "binary" && r.Status == "not_applicable" {
		return fmt.Errorf("二进制专项不能跳过；无法恢复代码时记录 blocked、实际尝试与恢复条件")
	}
	if len(r.EvidenceIDs) == 0 || len(r.EvidenceIDs) > 20 || len(r.Traces) > 64 {
		return ErrInvalid
	}
	ids := map[string]bool{}
	for _, id := range r.EvidenceIDs {
		if !ValidID(id) {
			return ErrInvalid
		}
		ids[id] = true
	}
	if r.Status == "analyzed" && len(r.Traces) == 0 {
		return fmt.Errorf("已分析必须记录输入→长度→容量→写入→边界路径，字符串命中不算完成")
	}
	if r.Status == "not_applicable" && len(r.Traces) != 0 {
		return ErrInvalid
	}
	for _, trace := range r.Traces {
		for _, v := range []string{trace.Source, trace.Length, trace.Capacity, trace.Sink, trace.Bounds, trace.Arithmetic, trace.Lifetime} {
			if strings.TrimSpace(v) == "" || !ValidText(v, 8000) {
				return fmt.Errorf("路径必须包含输入位置、长度、容量、写入位置、边界、整数运算和生命周期；未知须说明原因")
			}
		}
		if !oneOf(trace.Verdict, "risk", "bounded", "unknown") || len(trace.EvidenceIDs) == 0 {
			return ErrInvalid
		}
		for _, id := range trace.EvidenceIDs {
			if !ids[id] {
				return fmt.Errorf("路径证据必须包含在本专项 evidenceIds 中")
			}
		}
	}
	return nil
}

func (r MemoryReview) ValidateEvidence(evidence []Evidence) error {
	if err := r.Validate(); err != nil {
		return err
	}
	byID := map[string]Evidence{}
	code := false
	attempted := false
	for _, e := range evidence {
		byID[e.ID] = e
		usable := oneOf(e.Status, "complete", "partial")
		code = code || usable && oneOf(e.Tool, "analyze_function", "disassemble", "read")
		attempted = attempted || oneOf(e.Tool, "extract", "prepare_program", "languages", "search_procedures", "analyze_function", "disassemble", "recover_function", "xrefs", "trace_native_values", "read")
	}
	for _, id := range r.EvidenceIDs {
		if _, ok := byID[id]; !ok {
			return fmt.Errorf("必须引用当前任务保存的证据 ID")
		}
	}
	if r.Status == "analyzed" && !code {
		return fmt.Errorf("已分析需引用实际反编译/代码读取证据；枚举、字符串和规则扫描不足以完成内存安全专项")
	}
	if r.Status == "blocked" && !attempted {
		return fmt.Errorf("受阻需引用解包、处理器发现、转换、函数检索、代码读取或逆向分析的实际尝试，不能仅以高熵/字符串结束")
	}
	if r.Status == "not_applicable" {
		usable := false
		for _, e := range evidence {
			usable = usable || oneOf(e.Status, "complete", "partial")
		}
		if !usable {
			return fmt.Errorf("工具不可用不能证明不适用，请保存 blocked")
		}
	}
	for _, trace := range r.Traces {
		traceCode := false
		for _, id := range trace.EvidenceIDs {
			e := byID[id]
			traceCode = traceCode || oneOf(e.Status, "complete", "partial") && oneOf(e.Tool, "analyze_function", "disassemble", "read")
		}
		if !traceCode {
			return fmt.Errorf("每条路径需关联成功/部分成功的反编译或代码读取证据")
		}
	}
	return nil
}

func MemoryReviews(raw json.RawMessage) map[string]MemoryReview {
	var a struct {
		MemorySafety map[string]MemoryReview `json:"memorySafety"`
	}
	_ = json.Unmarshal(raw, &a)
	if a.MemorySafety == nil {
		return map[string]MemoryReview{}
	}
	return a.MemorySafety
}

func PendingMemorySurfaces(raw json.RawMessage) []MemorySurface {
	reviews := MemoryReviews(raw)
	recheck := map[string]bool{}
	for _, id := range Coverage(raw).MemoryRecheck {
		recheck[id] = true
	}
	pending := []MemorySurface{}
	for _, surface := range MemorySurfaces {
		r, ok := reviews[surface.ID]
		if !ok || r.SurfaceID != surface.ID || r.Validate() != nil || recheck[surface.ID] {
			pending = append(pending, surface)
		}
	}
	return pending
}

func ValidateMemoryCompletion(raw json.RawMessage, checks []CheckResult) error {
	if pending := PendingMemorySurfaces(raw); len(pending) > 0 {
		names := []string{}
		for _, surface := range pending {
			names = append(names, surface.ID+"（"+surface.Title+"）")
		}
		return fmt.Errorf("内存安全专项尚未完成：%s。先主动追踪入口及边界，用 firmware_memory_review 保存路径或有实际尝试证据的阻塞原因", strings.Join(names, "、"))
	}
	reviews := MemoryReviews(raw)
	for _, surface := range MemorySurfaces {
		review := reviews[surface.ID]
		unresolved := review.Status == "blocked"
		for _, trace := range review.Traces {
			unresolved = unresolved || trace.Verdict != "bounded"
		}
		if !unresolved {
			continue
		}
		for _, check := range checks {
			if check.Status != "pass" {
				continue
			}
			for _, id := range surface.CheckIDs {
				if check.CheckID == id && oneOf(id, "NET-03", "WEB-06", "BIN-02") {
					return fmt.Errorf("%s 存在风险、未知或受阻路径，%s 不能标记通过", review.SurfaceID, id)
				}
			}
		}
	}
	return nil
}
