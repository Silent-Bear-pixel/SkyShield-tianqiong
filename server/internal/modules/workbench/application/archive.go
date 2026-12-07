package application

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	MaxArchiveBytes = 32 << 20
	MaxSourceBytes  = 64 << 20
	MaxFileBytes    = 2 << 20
	MaxSourceFiles  = 10000
)

func ValidSourcePath(p string) bool {
	return len(p) > 0 && len(p) <= 512 && utf8.ValidString(p) && !strings.ContainsAny(p, "\\\x00\r\n:") && !strings.HasPrefix(p, "/") && path.Clean(p) == p && p != "." && p != ".." && !strings.HasPrefix(p, "../")
}

// ParseArchive never extracts to a filesystem or runs repository code. Limits
// apply to actual decompressed bytes as well as untrusted ZIP header sizes.
func ParseArchive(raw []byte) ([]SourceFile, string, error) {
	if len(raw) == 0 || len(raw) > MaxArchiveBytes {
		return nil, "", fmt.Errorf("%w: ZIP must be at most 32 MiB", ErrInvalid)
	}
	archive, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || len(archive.File) > MaxSourceFiles {
		return nil, "", fmt.Errorf("%w: invalid ZIP or too many entries", ErrInvalid)
	}
	files := make([]SourceFile, 0, len(archive.File))
	seen := map[string]bool{}
	var total int64
	for _, entry := range archive.File {
		p := strings.TrimSuffix(entry.Name, "/")
		if !ValidSourcePath(p) || entry.Mode()&(fs.ModeSymlink|fs.ModeDevice|fs.ModeNamedPipe|fs.ModeSocket) != 0 {
			return nil, "", fmt.Errorf("%w: unsafe archive entry", ErrInvalid)
		}
		if entry.FileInfo().IsDir() {
			continue
		}
		if seen[p] || entry.UncompressedSize64 > MaxFileBytes {
			return nil, "", fmt.Errorf("%w: duplicate path or file exceeds 2 MiB", ErrInvalid)
		}
		seen[p] = true
		reader, err := entry.Open()
		if err != nil {
			return nil, "", fmt.Errorf("%w: unreadable ZIP entry", ErrInvalid)
		}
		content, err := io.ReadAll(io.LimitReader(reader, MaxFileBytes+1))
		reader.Close()
		if err != nil || len(content) > MaxFileBytes {
			return nil, "", fmt.Errorf("%w: corrupt or oversized ZIP entry", ErrInvalid)
		}
		total += int64(len(content))
		if total > MaxSourceBytes {
			return nil, "", fmt.Errorf("%w: source exceeds 64 MiB", ErrInvalid)
		}
		digest := sha256.Sum256(content)
		files = append(files, SourceFile{Path: p, SHA256: fmt.Sprintf("%x", digest), Size: int64(len(content)), Text: utf8.Valid(content) && !bytes.ContainsRune(content, 0), Content: content})
	}
	if len(files) == 0 {
		return nil, "", fmt.Errorf("%w: empty source archive", ErrInvalid)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	digest := sha256.Sum256(raw)
	return files, fmt.Sprintf("%x", digest), nil
}
