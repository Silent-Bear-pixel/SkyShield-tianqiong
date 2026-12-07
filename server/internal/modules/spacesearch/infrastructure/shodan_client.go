package infrastructure

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	spaceapp "github.com/yyhuni/lunafox/server/internal/modules/spacesearch/application"
)

const ShodanBaseURL = "https://api.shodan.io"

type ShodanClient struct{ http providerHTTP }

func NewShodanClient(baseURL string, client *http.Client) *ShodanClient {
	if baseURL == "" {
		baseURL = ShodanBaseURL
	}
	return &ShodanClient{http: newProviderHTTP("Shodan", baseURL, client)}
}

type shodanRow struct {
	IP        string          `json:"ip_str"`
	Port      int             `json:"port"`
	Transport string          `json:"transport"`
	Product   string          `json:"product"`
	Version   string          `json:"version"`
	Hostnames []string        `json:"hostnames"`
	Domains   []string        `json:"domains"`
	SSL       json.RawMessage `json:"ssl"`
	Shodan    struct {
		Module string `json:"module"`
	} `json:"_shodan"`
	HTTP *struct {
		Host   string `json:"host"`
		Title  string `json:"title"`
		Server string `json:"server"`
	} `json:"http"`
	Location struct {
		Country     string `json:"country_code"`
		CountryName string `json:"country_name"`
		Region      string `json:"region_code"`
		City        string `json:"city"`
	} `json:"location"`
}

func (c *ShodanClient) Search(ctx context.Context, credentials spaceapp.Credentials, input spaceapp.SearchInput) (spaceapp.SearchResult, error) {
	params := url.Values{"key": {credentials.APIKey}, "query": {input.Query}, "page": {strconv.Itoa(input.Page)}, "minify": {"true"}, "fields": {"ip_str,port,transport,product,version,hostnames,domains,ssl.versions,http.host,http.title,http.server,_shodan.module,location"}}
	var response struct {
		Total   *int64      `json:"total"`
		Matches []shodanRow `json:"matches"`
		Error   string      `json:"error"`
	}
	if err := c.http.get(ctx, credentials, "/shodan/host/search", params, &response); err != nil {
		return spaceapp.SearchResult{}, err
	}
	if response.Error != "" {
		return spaceapp.SearchResult{}, providerFailure(c.http.name, response.Error, credentials)
	}
	if response.Total == nil || *response.Total < 0 || len(response.Matches) > 100 || (response.Matches == nil && *response.Total > 0) {
		return spaceapp.SearchResult{}, providerFailure(c.http.name, "返回的结果集合无效", credentials)
	}
	result := spaceapp.SearchResult{Total: *response.Total, Results: make([]spaceapp.Record, 0, len(response.Matches))}
	for _, row := range response.Matches {
		host := row.IP
		if len(row.Hostnames) > 0 {
			host = row.Hostnames[0]
		}
		domain := ""
		if len(row.Domains) > 0 {
			domain = row.Domains[0]
		}
		protocol := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(row.Shodan.Module), "-tcp"), "-udp")
		if protocol == "auto" {
			protocol = ""
		}
		server := strings.TrimSpace(row.Product + " " + row.Version)
		title := ""
		if row.HTTP != nil {
			if row.HTTP.Host != "" {
				host = row.HTTP.Host
			}
			protocol = "http"
			if strings.HasPrefix(row.Shodan.Module, "https") || (len(row.SSL) > 0 && string(row.SSL) != "null") {
				protocol = "https"
			}
			title = row.HTTP.Title
			if row.HTTP.Server != "" {
				server = row.HTTP.Server
			}
		}
		result.Results = append(result.Results, spaceapp.Record{Host: host, IP: row.IP, Port: row.Port, Protocol: protocol, Domain: domain, Title: title, Server: server, Country: row.Location.Country, CountryName: row.Location.CountryName, Region: row.Location.Region, City: row.Location.City, BaseProtocol: row.Transport})
	}
	return result, nil
}

func (c *ShodanClient) Test(ctx context.Context, credentials spaceapp.Credentials) error {
	var result struct {
		Plan  string `json:"plan"`
		Error string `json:"error"`
	}
	if err := c.http.get(ctx, credentials, "/api-info", url.Values{"key": {credentials.APIKey}}, &result); err != nil {
		return err
	}
	if result.Error != "" {
		return providerFailure(c.http.name, result.Error, credentials)
	}
	if result.Plan == "" {
		return providerFailure(c.http.name, "返回的账户信息无效", credentials)
	}
	return nil
}
