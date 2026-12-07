package infrastructure

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	app "github.com/yyhuni/lunafox/server/internal/modules/firmware/application"
)

type ImageStorage struct{ Root string }
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(b)
}
func (s ImageStorage) Put(ctx context.Context, project string, r io.Reader) (app.Image, error) {
	out := app.Image{ID: uuid.NewString(), ProjectID: project}
	if !app.ValidID(project) || !filepath.IsAbs(s.Root) {
		return out, app.ErrInvalid
	}
	dir := filepath.Join(s.Root, "images", project)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return out, e
	}
	out.StorageKey = filepath.Join("images", project, out.ID+".bin")
	path := filepath.Join(s.Root, out.StorageKey)
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return out, e
	}
	success := false
	defer func() {
		_ = f.Close()
		if !success {
			_ = os.Remove(path)
		}
	}()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(f, h), io.LimitReader(contextReader{ctx, r}, app.MaxImageBytes+1))
	if e != nil {
		return out, e
	}
	if n == 0 || n > app.MaxImageBytes {
		return out, fmt.Errorf("%w：固件文件需为 1 字节至 2 GiB", app.ErrInvalid)
	}
	if e = f.Sync(); e != nil {
		return out, e
	}
	if e = f.Close(); e != nil {
		return out, e
	}
	out.Size = n
	out.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
	success = true
	return out, nil
}
func (s ImageStorage) Remove(key string) error {
	if !filepath.IsLocal(key) || !strings.HasPrefix(filepath.ToSlash(key), "images/") {
		return app.ErrInvalid
	}
	root, e := os.OpenRoot(s.Root)
	if e != nil {
		return e
	}
	defer root.Close()
	return root.Remove(key)
}
