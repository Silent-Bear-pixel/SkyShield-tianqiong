package infrastructure

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	spaceapp "github.com/yyhuni/lunafox/server/internal/modules/spacesearch/application"
)

const HunterBaseURL = "https://hunter.qianxin.com"

type HunterClient struct{ http providerHTTP }

func NewHunterClient(baseURL string, client *http.Client) *HunterClient {
	if baseURL == "" {
		baseURL = HunterBaseURL
	}
	return &HunterClient{http: newProviderHTTP("Hunter（鹰图）", baseURL, client)}
}

type hunterRow struct {
	IP           string          `json:"ip"`
	Port         json.RawMessage `json:"port"`
	Domain       string          `json:"domain"`
	URL          string          `json:"url"`
	Title        string          `json:"web_title"`
	Protocol     string          `json:"protocol"`
	BaseProtocol string          `json:"base_protocol"`
	Country      string          `json:"country"`
	Province     string          `json:"province"`
	City         string          `json:"city"`
	ICP          string          `json:"icp"`
	ICPNumber    string          `json:"number"`
	HeaderServer string          `json:"header_server"`
	Component    []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"component"`
}

func (c *HunterClient) Search(ctx context.Context, credentials spaceapp.Credentials, input spaceapp.SearchInput) (spaceapp.SearchResult, error) {
	params := url.Values{"api-key": {credentials.APIKey}, "search": {base64.URLEncoding.EncodeToString([]byte(input.Query))}, "page": {strconv.Itoa(input.Page)}, "page_size": {strconv.Itoa(input.PageSize)}, "is_web": {"3"}}
	var response struct {
		Code    *int   `json:"code"`
		Message string `json:"message"`
		Msg     string `json:"msg"`
		Data    *struct {
			Total *int64      `json:"total"`
			Arr   []hunterRow `json:"arr"`
		} `json:"data"`
	}
	if err := c.http.get(ctx, credentials, "/openApi/search", params, &response); err != nil {
		return spaceapp.SearchResult{}, err
	}
	if response.Code == nil {
		return spaceapp.SearchResult{}, providerFailure(c.http.name, "返回的数据格式无效", credentials)
	}
	if *response.Code != 200 {
		message := response.Message
		if message == "" {
			message = response.Msg
		}
		return spaceapp.SearchResult{}, providerFailure(c.http.name, message, credentials)
	}
	if response.Data == nil || response.Data.Total == nil || *response.Data.Total < 0 || len(response.Data.Arr) > input.PageSize || (response.Data.Arr == nil && *response.Data.Total > 0) {
		return spaceapp.SearchResult{}, providerFailure(c.http.name, "返回的结果集合无效", credentials)
	}
	result := spaceapp.SearchResult{Total: *response.Data.Total, Results: make([]spaceapp.Record, 0, len(response.Data.Arr))}
	for _, row := range response.Data.Arr {
		portText, _ := scalar(row.Port)
		port, _ := strconv.Atoi(portText)
		host := row.URL
		if host == "" {
			host = row.Domain
		}
		if host == "" {
			host = row.IP
		}
		server := row.HeaderServer
		if server == "" {
			parts := []string{}
			for _, component := range row.Component {
				if component.Name != "" {
					parts = append(parts, strings.TrimSpace(component.Name+" "+component.Version))
				}
			}
			server = strings.Join(parts, ", ")
		}
		icp := row.ICP
		if icp == "" {
			icp = row.ICPNumber
		}
		result.Results = append(result.Results, spaceapp.Record{Host: host, IP: row.IP, Port: port, Domain: row.Domain, Protocol: row.Protocol, BaseProtocol: row.BaseProtocol, Title: row.Title, Server: server, CountryName: row.Country, Region: row.Province, City: row.City, ICP: icp})
	}
	return result, nil
}

// Hunter has no account-info API in this integration. This explicit test uses
// the documentation address space and is labelled as a potentially billed query.
func (c *HunterClient) Test(ctx context.Context, credentials spaceapp.Credentials) error {
	_, err := c.Search(ctx, credentials, spaceapp.SearchInput{Query: `ip="192.0.2.1"`, Page: 1, PageSize: 10})
	return err
}
