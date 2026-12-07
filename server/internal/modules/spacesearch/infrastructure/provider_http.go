package infrastructure

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	spaceapp "github.com/yyhuni/lunafox/server/internal/modules/spacesearch/application"
)

type ProviderError struct{ Message string }

func (e *ProviderError) Error() string { return e.Message }
func (e *ProviderError) Unwrap() error { return spaceapp.ErrProvider }

type providerHTTP struct {
	name, baseURL string
	client        *http.Client
}

func newProviderHTTP(name, baseURL string, client *http.Client) providerHTTP {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	copyClient := *client
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if copyClient.Timeout == 0 {
		copyClient.Timeout = 30 * time.Second
	}
	return providerHTTP{name: name, baseURL: strings.TrimRight(baseURL, "/"), client: &copyClient}
}

func providerFailure(name, message string, credentials spaceapp.Credentials) error {
	for _, secret := range []string{credentials.APIKey, url.QueryEscape(credentials.APIKey), url.PathEscape(credentials.APIKey), credentials.Email, url.QueryEscape(credentials.Email)} {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "[已隐藏]")
		}
	}
	runes := []rune(strings.TrimSpace(message))
	if len(runes) > 300 {
		runes = runes[:300]
	}
	if len(runes) == 0 {
		runes = []rune("请求被拒绝，请检查查询语法、账户权限和可用额度")
	}
	return &ProviderError{Message: name + "：" + string(runes)}
}

func (c providerHTTP) get(ctx context.Context, credentials spaceapp.Credentials, path string, params url.Values, output any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path+"?"+params.Encode(), nil)
	if err != nil {
		return providerFailure(c.name, "无法创建请求", credentials)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return providerFailure(c.name, "连接失败或请求超时", credentials)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024+1))
	if err != nil || len(body) > 4*1024*1024 {
		return providerFailure(c.name, "返回内容过大或读取失败", credentials)
	}
	if resp.StatusCode != http.StatusOK {
		var failure struct {
			Error   string `json:"error"`
			Message string `json:"message"`
			Msg     string `json:"msg"`
		}
		_ = json.Unmarshal(body, &failure)
		detail := failure.Error
		if detail == "" {
			detail = failure.Message
		}
		if detail == "" {
			detail = failure.Msg
		}
		return providerFailure(c.name, fmt.Sprintf("HTTP %d %s", resp.StatusCode, detail), credentials)
	}
	if err = json.Unmarshal(body, output); err != nil {
		return providerFailure(c.name, "返回的数据格式无效", credentials)
	}
	return nil
}
