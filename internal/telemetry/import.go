package telemetry

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/redrix-dev/theseus/internal/store"
)

// MaxImportBytes bounds one uploaded file.
const MaxImportBytes = 64 << 20

// ImportRequest is one operator upload.
type ImportRequest struct {
	ProjectID string
	Name      string // source name: becomes part of every evidence id (ev:<name>:<n>)
	Format    string // jsonl | json | csv | xml
	FileName  string
	Notes     string // operator-stated visibility and retention limits
	Data      []byte
	Grant     bool   // grant the new source to the incident scope
	Actor     string // who imported ("operator", "demo")
}

var sourceName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

// Import parses, normalizes and commits one file as a new source. Items that
// cannot be read are kept on the source as rejections; nothing is dropped
// silently. The commit is one transaction (store.ImportEvidence).
func Import(db *store.DB, req ImportRequest) (store.ImportResult, error) {
	req.Name = strings.ToLower(strings.TrimSpace(req.Name))
	if !sourceName.MatchString(req.Name) {
		return store.ImportResult{}, errors.New("source name must be 1-40 characters: lowercase letters, digits, '-' or '_', starting with a letter or digit")
	}
	imp, ok := Importers[req.Format]
	if !ok {
		return store.ImportResult{}, fmt.Errorf("format must be one of %s", strings.Join(FormatIDs, ", "))
	}
	if len(req.Data) == 0 {
		return store.ImportResult{}, errors.New("the file is empty")
	}
	if len(req.Data) > MaxImportBytes {
		return store.ImportResult{}, fmt.Errorf("the file is %d bytes, over the %d-byte import limit", len(req.Data), MaxImportBytes)
	}
	if req.Actor == "" {
		req.Actor = "operator"
	}
	sum := sha256.Sum256(req.Data)
	src := store.EvSource{
		ProjectID: req.ProjectID, Name: req.Name, Format: req.Format,
		Acquisition: fmt.Sprintf("import:%s by %s", req.Format, req.Actor),
		FileName:    req.FileName, FileSHA256: hex.EncodeToString(sum[:]), FileSize: int64(len(req.Data)),
		Notes: strings.TrimSpace(req.Notes),
	}
	var recs []store.EvRecord
	err := imp.Parse(req.Data, func(it RawItem) {
		if it.Err != nil {
			src.Rejected = append(src.Rejected, store.Rejected{Ref: it.Ref, Reason: it.Err.Error()})
			return
		}
		if len(it.Fields) == 0 {
			src.Rejected = append(src.Rejected, store.Rejected{Ref: it.Ref, Reason: "no fields"})
			return
		}
		recs = append(recs, Normalize(it))
	})
	if err != nil {
		return store.ImportResult{}, fmt.Errorf("%s: %w", req.Format, err)
	}
	if len(recs) == 0 {
		return store.ImportResult{}, fmt.Errorf("no records could be read (%d rejected); nothing was imported", len(src.Rejected))
	}
	return db.ImportEvidence(src, recs, req.Grant, req.Actor)
}
