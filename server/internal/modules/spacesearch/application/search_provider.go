package application

type ProviderID string

const (
	FOFA   ProviderID = "fofa"
	Hunter ProviderID = "hunter"
	Shodan ProviderID = "shodan"
)

func (p ProviderID) Name() string {
	switch p {
	case FOFA:
		return "FOFA"
	case Hunter:
		return "Hunter（鹰图）"
	case Shodan:
		return "Shodan"
	default:
		return "网络空间搜索"
	}
}

func (p ProviderID) CredentialScope() string {
	return "tianqiong/network-search/" + string(p) + "/v1"
}
