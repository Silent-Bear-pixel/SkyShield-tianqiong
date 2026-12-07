package infrastructure

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"html"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
)

//go:embed report_pdf.css
var reportPDFStyle string

// Bound concurrent browser processes, independently of Agent analysis budgets.
var reportPDFSlots = make(chan struct{}, 2)

type ReportPDF struct{}

func reportHTML(report app.Report) ([]byte, error) {
	var body bytes.Buffer
	markdown := goldmark.New(goldmark.WithExtensions(extension.GFM), goldmark.WithParserOptions(parser.WithAutoHeadingID()))
	// Raw HTML and dangerous link protocols remain disabled. The CSP also
	// prevents Markdown image URLs from loading files or making network calls.
	if err := markdown.Convert([]byte(report.Markdown), &body); err != nil {
		return nil, err
	}
	title := html.EscapeString(strings.TrimSuffix(report.Filename, ".md"))
	return []byte(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src 'none'; font-src 'none'; base-uri 'none'; form-action 'none'"><title>` + title + `</title><style>` + reportPDFStyle + `</style></head><body><main>` + body.String() + `</main></body></html>`), nil
}

func reportBrowser() (string, error) {
	if configured := os.Getenv("SKYSHIELD_REPORT_BROWSER"); configured != "" {
		return exec.LookPath(configured)
	}
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable"} {
		if binary, err := exec.LookPath(name); err == nil {
			return binary, nil
		}
	}
	return "", fmt.Errorf("未找到 Chromium / Google Chrome")
}

func (p *ReportPDF) Render(ctx context.Context, report app.Report) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	select {
	case reportPDFSlots <- struct{}{}:
		defer func() { <-reportPDFSlots }()
	case <-ctx.Done():
		return nil, fmt.Errorf("%w：PDF 导出等待超时，请重试", app.ErrUnavailable)
	}
	browser, err := reportBrowser()
	if err != nil {
		return nil, fmt.Errorf("%w：PDF 导出需要安装 Chromium / Google Chrome 与中文字体，仍可下载 Markdown 报告", app.ErrUnavailable)
	}
	document, err := reportHTML(report)
	if err != nil {
		return nil, err
	}
	directory, err := os.MkdirTemp("", "skyshield-firmware-report-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(directory)
	input, output := filepath.Join(directory, "report.html"), filepath.Join(directory, "report.pdf")
	if err = os.WriteFile(input, document, 0o600); err != nil {
		return nil, err
	}
	fileURL := (&url.URL{Scheme: "file", Path: input}).String()
	args := []string{"--headless", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
		"--disable-extensions", "--disable-background-networking", "--disable-component-update", "--disable-sync",
		"--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND", "--user-data-dir=" + filepath.Join(directory, "profile"),
		"--no-pdf-header-footer", "--generate-pdf-document-outline", "--print-to-pdf=" + output, fileURL}
	// The official server container runs as root. Other local installations
	// retain Chromium's sandbox unless an administrator explicitly opts out.
	if os.Geteuid() == 0 || os.Getenv("SKYSHIELD_REPORT_NO_SANDBOX") == "true" {
		args = append([]string{"--no-sandbox"}, args...)
	}
	cmd := exec.CommandContext(ctx, browser, args...)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = 5 * time.Second
	if err = cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w：PDF 生成失败或超时，请重试或下载 Markdown 报告（%v）", app.ErrUnavailable, err)
	}
	info, err := os.Stat(output)
	if err != nil || info.Size() > 64<<20 {
		return nil, fmt.Errorf("%w：PDF 文件未生成或超过导出容量，请下载 Markdown 报告", app.ErrUnavailable)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		return nil, fmt.Errorf("%w：PDF 文件格式无效", app.ErrUnavailable)
	}
	return data, nil
}
