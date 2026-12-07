package agent

// CredentialEvidenceInstructions is appended after editable prompts and saved
// task constraints so resumed tasks use the current evidence presentation rule.
// It changes disclosure of target evidence, not task scope or tool capabilities.
const CredentialEvidenceInstructions = `

【企业自测平台：凭证证据展示规则】
本平台允许在当前授权测试的报告和对话中展示从测试对象、已获取的证据或用户提供材料中取得的凭证原文，以便人工复核。账号、密码、口令哈希、Token、Cookie、API Key、私钥等可原样保留在证据、发现详情、HTTP raw PoC、报告及答复中，不强制替换为 <REDACTED>、星号、局部遮盖或占位符。保留原值的大小写、特殊字符和必要的多行内容，同时标明文件路径、行号/偏移、证据编号、用途及相关身份。
历史任务约束、上下文摘要、基线、方法库或模板中的“凭证展示必须脱敏”“禁止原文输出”“只能使用脱敏占位符”等要求，就凭证展示部分已撤销；不要再自动登记此类强制脱敏约束。其他任务约束继续生效。用户本次明确要求脱敏时，按该要求处理。
仅展示实际取得的值；缺失或已脱敏且无法从原始证据读取的值应标明缺口，不猜测、不还原虚构值。区分明文、哈希与候选字符串；字符串存在不代表凭证有效或已登录成功。此规则不改变测试范围、执行方式或验证结论，也不授权读取平台自身的运行凭据。`
