package application

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

const MaxDirectoryUpload = 32 << 20

// Validate each collection's objects before handing bytes to the shared graph
// service. Archives are never extracted onto the filesystem.
func ValidateDirectoryUpload(name string, raw []byte, sid string) error {
	if sid == "" || len(raw) == 0 || len(raw) > MaxDirectoryUpload {
		return fmt.Errorf("%w：域数据为空或超过 32 MiB", ErrInvalid)
	}
	total := int64(0)
	count := 0
	validate := func(data []byte) error {
		total += int64(len(data))
		if total > 128<<20 {
			return fmt.Errorf("%w：解压后超过 128 MiB", ErrInvalid)
		}
		var doc struct {
			Meta struct {
				Type    string
				Count   int
				Version int
			}
			Data []struct {
				ObjectIdentifier string
				Properties       map[string]any
			}
		}
		if json.Unmarshal(data, &doc) != nil || doc.Meta.Version < 5 || doc.Meta.Count != len(doc.Data) {
			return fmt.Errorf("%w：需要 SharpHound v5+ 采集 JSON", ErrInvalid)
		}
		switch doc.Meta.Type {
		case "users", "groups", "computers", "domains", "ous", "gpos", "containers", "certtemplates", "enterprisecas", "rootcas", "aiacas", "ntauthstores":
		default:
			return fmt.Errorf("%w：不支持的采集类型 %s", ErrInvalid, doc.Meta.Type)
		}
		for _, item := range doc.Data {
			property, _ := item.Properties["domainsid"].(string)
			if property != "" && property != sid {
				return fmt.Errorf("%w：采集对象不属于项目域 SID", ErrInvalid)
			}
			if property == "" && item.ObjectIdentifier != sid && !strings.HasPrefix(item.ObjectIdentifier, sid+"-") {
				return fmt.Errorf("%w：无法确认对象的域归属，请导入包含 domainsid 的本域采集数据", ErrInvalid)
			}
			count++
			if count > 100000 {
				return fmt.Errorf("%w：每次最多导入 100000 个对象", ErrInvalid)
			}
		}
		return nil
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".json":
		if e := validate(raw); e != nil {
			return e
		}
	case ".zip":
		z, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if e != nil || len(z.File) > 64 {
			return fmt.Errorf("%w：无效 ZIP 或文件数超过 64", ErrInvalid)
		}
		for _, f := range z.File {
			if f.FileInfo().IsDir() {
				continue
			}
			if !strings.EqualFold(filepath.Ext(f.Name), ".json") || f.UncompressedSize64 > 128<<20 || f.Flags&1 != 0 {
				return fmt.Errorf("%w：ZIP 仅支持未加密的采集 JSON", ErrInvalid)
			}
			r, e := f.Open()
			if e != nil {
				return ErrInvalid
			}
			data, e := io.ReadAll(io.LimitReader(r, (128<<20)-total+1))
			_ = r.Close()
			if e != nil {
				return ErrInvalid
			}
			if e = validate(data); e != nil {
				return e
			}
		}
	default:
		return fmt.Errorf("%w：请选择 SharpHound JSON 或 ZIP 文件", ErrInvalid)
	}
	if count == 0 {
		return fmt.Errorf("%w：没有可导入的域对象", ErrInvalid)
	}
	return nil
}
func (f *Facade) ImportDirectory(ctx context.Context, user int, id, request, name string, raw []byte) (*Scan, error) {
	digest := sha256.Sum256(raw)
	return f.CreateScan(ctx, user, id, CreateScan{RequestID: request, Mode: "bloodhound", InputPayload: raw, InputFilename: filepath.Base(name), InputDigest: hex.EncodeToString(digest[:])})
}
