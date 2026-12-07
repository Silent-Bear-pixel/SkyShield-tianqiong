package airuntime

import (
	_ "embed"
	"os"
	"path/filepath"

	"github.com/yyhuni/lunafox/engine-go/httpclient"
)

//go:embed python_http_defaults.py
var pythonHTTPDefaults []byte

// writeHTTPClientDefaults changes only one managed worker. Explicit curl flags
// and Python request headers still override these defaults.
func writeHTTPClientDefaults(parent string) (string, []string, error) {
	dir, err := os.MkdirTemp(parent, "http-defaults-")
	if err != nil {
		return "", nil, err
	}
	userAgent := httpclient.RandomUserAgent()
	for name, data := range map[string][]byte{
		".curlrc":          []byte("user-agent = \"" + userAgent + "\"\n"),
		"sitecustomize.py": pythonHTTPDefaults,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			_ = os.RemoveAll(dir)
			return "", nil, err
		}
	}
	return dir, []string{"CURL_HOME=" + dir, "PYTHONPATH=" + dir, "SKYSHIELD_HTTP_USER_AGENT=" + userAgent}, nil
}
