// Package aiwordlist makes catalog dictionaries available inside an Agent's
// workspace. Execution never depends on a host distribution's dictionary paths.
package aiwordlist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/uuid"
	catalog "github.com/yyhuni/lunafox/server/internal/modules/catalog/domain"
)

type Source interface {
	List(context.Context) ([]catalog.Wordlist, error)
	GetByResourceName(context.Context, string) (*catalog.Wordlist, error)
}

type Service struct {
	Source      Source
	StorageRoot string
}

type Entry struct {
	Name        string   `json:"name"`
	FileName    string   `json:"fileName"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
	LineCount   int      `json:"lineCount"`
	FileSize    int64    `json:"fileSize"`
	SHA256      string   `json:"sha256"`
}

type Prepared struct {
	Entry
	Path        string `json:"path"`
	Purpose     string `json:"purpose"`
	Environment string `json:"environment,omitempty"`
}

func entry(w catalog.Wordlist) Entry {
	return Entry{w.ResourceName(), w.FileName, w.Description, w.Tags, w.LineCount, w.FileSize, w.FileHash}
}

func Environment(purpose string) string {
	return map[string]string{"subdomain": "RECON_DNS_WORDLIST", "resolver": "RECON_RESOLVERS", "directory": "RECON_WEB_WORDLIST"}[purpose]
}

func validPurpose(purpose string) bool { return Environment(purpose) != "" || purpose == "generic" }

func (s *Service) List(ctx context.Context, purpose string) ([]Entry, error) {
	if s == nil || s.Source == nil {
		return nil, errors.New("平台字典服务未配置")
	}
	if purpose != "" && !validPurpose(purpose) {
		return nil, errors.New("字典用途无效")
	}
	items, err := s.Source.List(ctx)
	if err != nil {
		return nil, err
	}
	result := []Entry{}
	for _, item := range items {
		if purpose == "" || purpose == "generic" || slices.Contains(item.Tags, purpose) {
			result = append(result, entry(item))
		}
	}
	return result, nil
}

func (s *Service) selectWordlist(ctx context.Context, purpose, name string) (*catalog.Wordlist, error) {
	if s == nil || s.Source == nil {
		return nil, errors.New("平台字典服务未配置")
	}
	if !validPurpose(purpose) {
		return nil, errors.New("字典用途无效")
	}
	if name != "" {
		return s.Source.GetByResourceName(ctx, name)
	}
	items, err := s.Source.List(ctx)
	if err != nil {
		return nil, err
	}
	var selected *catalog.Wordlist
	for _, item := range items {
		if !slices.Contains(item.Tags, "default") || !slices.Contains(item.Tags, purpose) {
			continue
		}
		if selected != nil {
			return nil, fmt.Errorf("存在多个 %s 默认字典，请从 list_agent_wordlists 选择明确的 wordlists/{id}", purpose)
		}
		copy := item
		selected = &copy
	}
	if selected == nil {
		return nil, fmt.Errorf("未找到 %s 默认字典，请在工具→字典中上传或选择已有字典", purpose)
	}
	return selected, nil
}

// Prepare snapshots one catalog file into a caller-owned workspace. The model
// supplies a resource name, never a host path. Hash verification prevents a
// concurrently replaced or edited file from being mislabeled as this version.
func (s *Service) Prepare(ctx context.Context, workspace *os.Root, purpose, name string) (Prepared, error) {
	w, err := s.selectWordlist(ctx, purpose, name)
	if err != nil {
		return Prepared{}, err
	}
	if w == nil || w.ID <= 0 {
		return Prepared{}, errors.New("字典不存在")
	}
	if !filepath.IsAbs(s.StorageRoot) {
		return Prepared{}, errors.New("平台字典存储目录无效")
	}
	rel, err := filepath.Rel(s.StorageRoot, w.FilePath)
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		return Prepared{}, errors.New("字典不在应用数据目录内")
	}
	storage, err := os.OpenRoot(s.StorageRoot)
	if err != nil {
		return Prepared{}, errors.New("无法访问平台字典存储目录")
	}
	defer storage.Close()
	info, err := storage.Lstat(rel)
	if err != nil || !info.Mode().IsRegular() {
		return Prepared{}, errors.New("字典文件缺失或不是普通文件，请检查工具→字典")
	}
	src, err := storage.Open(rel)
	if err != nil {
		return Prepared{}, err
	}
	defer src.Close()
	if err = workspace.MkdirAll(".wordlists", 0700); err != nil {
		return Prepared{}, err
	}
	tmp := filepath.Join(".wordlists", ".copy-"+uuid.NewString())
	dst, err := workspace.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return Prepared{}, err
	}
	defer workspace.Remove(tmp)
	hash := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(dst, hash), contextReader{ctx, src})
	closeErr := dst.Close()
	if copyErr != nil {
		return Prepared{}, copyErr
	}
	if closeErr != nil {
		return Prepared{}, closeErr
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if size != w.FileSize || !strings.EqualFold(digest, w.FileHash) {
		return Prepared{}, errors.New("字典内容已变化，请在工具→字典中刷新后重试")
	}
	if size == 0 {
		return Prepared{}, errors.New("所选字典为空，请选择有内容的字典")
	}
	if err = ctx.Err(); err != nil {
		return Prepared{}, err
	}
	dest := filepath.Join(".wordlists", fmt.Sprintf("%d-%s.txt", w.ID, digest))
	if err = workspace.Rename(tmp, dest); err != nil {
		return Prepared{}, err
	}
	result := Prepared{Entry: entry(*w), Path: filepath.Join(workspace.Name(), dest), Purpose: purpose, Environment: Environment(purpose)}
	data, err := json.Marshal(result)
	if err != nil {
		return Prepared{}, err
	}
	// Each purpose has its own atomic selector, so independent preparations do
	// not overwrite each other's settings. Session deletion removes snapshots.
	if err = workspace.WriteFile(tmp, data, 0600); err != nil {
		return Prepared{}, err
	}
	if err = workspace.Rename(tmp, filepath.Join(".wordlists", purpose+".json")); err != nil {
		return Prepared{}, err
	}
	return result, nil
}

type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}
