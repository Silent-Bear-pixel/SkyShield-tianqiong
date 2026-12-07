package persistence

// SourceFile is the immutable storage row used for bounded batch inserts.
type SourceFile struct {
	RevisionID string
	Path       string
	SHA256     string
	Size       int64
	Text       bool
	Content    []byte
}

func (SourceFile) TableName() string { return "code_audit_file" }
