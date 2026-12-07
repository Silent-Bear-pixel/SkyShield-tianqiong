package infrastructure

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/yyhuni/lunafox/engine-go/httpclient"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yyhuni/lunafox/server/internal/airuntime"
)

type bloodhoundHTTP struct {
	base, id, key string
	client        *http.Client
}

func newBloodhoundHTTP(config airuntime.MCPConfig) (*bloodhoundHTTP, error) {
	env := config.Env
	host := env["BLOODHOUND_DOMAIN"]
	scheme := env["BLOODHOUND_SCHEME"]
	if scheme == "" {
		scheme = "https"
	}
	port := env["BLOODHOUND_PORT"]
	if port == "" {
		port = "443"
	}
	n, e := strconv.Atoi(port)
	if e != nil || n < 1 || n > 65535 || (scheme != "http" && scheme != "https") || host == "" || strings.ContainsAny(host, "/ @?#\r\n") || env["BLOODHOUND_TOKEN_ID"] == "" || env["BLOODHOUND_TOKEN_KEY"] == "" {
		return nil, errors.New("导入需要配置 BloodHound 地址及 API 令牌环境变量")
	}
	transport := httpclient.CloneDefaultTransport()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.EqualFold(env["BLOODHOUND_VERIFY_TLS"], "false") {
		transport.TLSClientConfig.InsecureSkipVerify = true
	} // administrator's explicit MCP connection setting
	return &bloodhoundHTTP{base: scheme + "://" + net.JoinHostPort(host, port), id: env["BLOODHOUND_TOKEN_ID"], key: env["BLOODHOUND_TOKEN_KEY"], client: &http.Client{Transport: httpclient.WithBrowserHeaders(transport), Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *bloodhoundHTTP) request(ctx context.Context, method, path string, body []byte, contentType string) ([]byte, error) {
	stamp := time.Now().UTC().Format(time.RFC3339)
	sign := func(key, data []byte) []byte { h := hmac.New(sha256.New, key); h.Write(data); return h.Sum(nil) }
	signature := sign(sign(sign([]byte(c.key), []byte(method+path)), []byte(stamp[:13])), body)
	req, e := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if e != nil {
		return nil, errors.New("BloodHound 请求配置无效")
	}
	req.Header.Set("Authorization", "bhesignature "+c.id)
	req.Header.Set("RequestDate", stamp)
	req.Header.Set("Signature", base64.StdEncoding.EncodeToString(signature))
	req.Header.Set("Content-Type", contentType)
	resp, e := c.client.Do(req)
	if e != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("BloodHound 连接失败或请求超时")
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 8<<20+1))
	if e != nil || len(raw) > 8<<20 {
		return nil, errors.New("BloodHound 响应读取失败或超过限制")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("BloodHound 返回 HTTP %d，请检查 API 令牌权限与导入数据格式", resp.StatusCode)
	}
	return raw, nil
}
func (c *bloodhoundHTTP) ingest(ctx context.Context, name string, data []byte, progress func(string)) error {
	defer c.client.CloseIdleConnections()
	raw, e := c.request(ctx, "POST", "/api/v2/file-upload/start", nil, "application/json")
	if e != nil {
		return e
	}
	var started struct{ Data struct{ ID int64 } }
	if json.Unmarshal(raw, &started) != nil || started.Data.ID <= 0 {
		return errors.New("BloodHound 未返回有效导入任务")
	}
	id := started.Data.ID
	path := fmt.Sprintf("/api/v2/file-upload/%d", id)
	kind := "application/json"
	if strings.EqualFold(filepath.Ext(name), ".zip") {
		kind = "application/zip"
	}
	if _, e = c.request(ctx, "POST", path, data, kind); e != nil {
		return fmt.Errorf("BloodHound 导入任务 %d 上传失败：%w", id, e)
	}
	if _, e = c.request(ctx, "POST", path+"/end", nil, "application/json"); e != nil {
		return e
	}
	progress(fmt.Sprintf("BloodHound 导入任务 %d：等待入库与分析", id))
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("BloodHound 导入任务 %d 的等待已停止，远端入库可能仍在继续：%w", id, ctx.Err())
		case <-ticker.C:
			raw, e = c.request(ctx, "GET", "/api/v2/file-upload?id="+url.QueryEscape(fmt.Sprintf("eq:%d", id))+"&limit=1", nil, "application/json")
			if e != nil {
				return e
			}
			var jobs struct {
				Data []struct {
					ID          int64
					Status      int
					FailedFiles int `json:"failed_files"`
				}
			}
			if json.Unmarshal(raw, &jobs) != nil {
				return errors.New("BloodHound 导入状态无效")
			}
			for _, job := range jobs.Data {
				if job.ID != id {
					continue
				}
				switch job.Status {
				case 2:
					if job.FailedFiles != 0 {
						return fmt.Errorf("BloodHound 导入任务 %d 有 %d 个文件失败", id, job.FailedFiles)
					}
					return nil
				case 3, 4, 5, 8:
					return fmt.Errorf("BloodHound 导入任务 %d 未完整成功（状态 %d）", id, job.Status)
				case 7:
					progress(fmt.Sprintf("BloodHound 导入任务 %d：分析权限关系", id))
				}
			}
		}
	}
}
