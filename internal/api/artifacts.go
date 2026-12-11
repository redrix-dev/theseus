package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/redrix-dev/theseus/internal/store"
)

// Artifacts are the operator's receipts for claims the model cannot prove on
// its own (D1): a stored file, or a hash of one. The bytes live in the data
// directory under their sha256 and the database holds only the pointer, so a
// backup of deck.db stays the size of the record, not the evidence.
//
// The model has no tool that writes here. Attachment is an operator action.

func artifactDir(dataDir string) string { return filepath.Join(dataDir, "artifacts") }

// storeBlob writes r into the artifact directory under its hash and returns the
// hash and size. An identical file already on disk is not rewritten.
func storeBlob(dataDir string, r io.Reader) (sha string, size int64, err error) {
	dir := artifactDir(dataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(dir, ".incoming-*")
	if err != nil {
		return "", 0, err
	}
	defer func() {
		tmp.Close()
		os.Remove(tmp.Name())
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), r)
	if err != nil {
		return "", 0, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	dst := filepath.Join(dir, sum)
	if _, err := os.Stat(dst); err == nil {
		return sum, n, nil // content-addressed: the same bytes are one file
	}
	if err := tmp.Close(); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return "", 0, err
	}
	return sum, n, nil
}

// uploadArtifact attaches a file (multipart "file") or a hash-only reference
// (JSON {"sha256","name"}) to a claim.
func (s *Server) uploadArtifact(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.project(w, r)
	if !ok {
		return
	}
	cid, err := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if err != nil {
		fail(w, 400, errors.New("claim id must be a number"))
		return
	}
	claim, err := s.E.DB.Claim(ws.ID, cid)
	if err != nil {
		fail(w, 404, err)
		return
	}
	a := store.Artifact{ProjectID: ws.ID, ClaimID: cid, Origin: "upload"}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(64 << 20); err != nil {
			fail(w, 400, fmt.Errorf("read upload: %w", err))
			return
		}
		f, hdr, err := r.FormFile("file")
		if err != nil {
			fail(w, 400, errors.New("missing file field"))
			return
		}
		defer f.Close()
		sha, size, err := storeBlob(s.E.DataDir, f)
		if err != nil {
			fail(w, 500, err)
			return
		}
		a.SHA256, a.Size, a.Name = sha, size, hdr.Filename
		if ct := hdr.Header.Get("Content-Type"); ct != "" {
			a.MediaType = ct
		} else if ext := filepath.Ext(hdr.Filename); ext != "" {
			a.MediaType = mime.TypeByExtension(ext)
		}
	} else {
		var in struct {
			SHA256 string `json:"sha256"`
			Name   string `json:"name"`
		}
		if err := readJSON(r, &in); err != nil {
			fail(w, 400, err)
			return
		}
		sum := strings.ToLower(strings.TrimSpace(in.SHA256))
		if len(sum) != 64 {
			fail(w, 400, errors.New("sha256 must be 64 hex characters"))
			return
		}
		if _, err := hex.DecodeString(sum); err != nil {
			fail(w, 400, errors.New("sha256 must be 64 hex characters"))
			return
		}
		a.SHA256, a.Name, a.Origin, a.Size = sum, strings.TrimSpace(in.Name), "hash", 0
	}
	if err := s.E.DB.AddArtifact(&a); err != nil {
		fail(w, 500, err)
		return
	}
	s.E.Bus.Publish(store.Event{ThreadID: claim.ThreadID, Agent: "operator", Kind: "artifact", Payload: mustEncode(a)})
	writeJSON(w, a)
}

// artifactBlob serves the stored bytes.
func (s *Server) artifactBlob(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.project(w, r)
	if !ok {
		return
	}
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil {
		fail(w, 400, errors.New("artifact id must be a number"))
		return
	}
	a, err := s.E.DB.Artifact(ws.ID, aid)
	if err != nil {
		fail(w, 404, err)
		return
	}
	if a.Origin == "hash" {
		fail(w, 404, errors.New("this artifact is a hash reference; the file was never uploaded"))
		return
	}
	path := filepath.Join(artifactDir(s.E.DataDir), a.SHA256)
	if _, err := os.Stat(path); err != nil {
		fail(w, 404, errors.New("the stored file is missing"))
		return
	}
	name := a.Name
	if name == "" {
		name = a.SHA256
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	if a.MediaType != "" {
		w.Header().Set("Content-Type", a.MediaType)
	}
	http.ServeFile(w, r, path)
}

// deleteArtifact removes the row, and the blob when nothing else references it.
func (s *Server) deleteArtifact(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.project(w, r)
	if !ok {
		return
	}
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil {
		fail(w, 400, errors.New("artifact id must be a number"))
		return
	}
	a, err := s.E.DB.DeleteArtifact(ws.ID, aid)
	if err != nil {
		fail(w, 404, err)
		return
	}
	if refs, err := s.E.DB.ArtifactRefs(a.SHA256); err == nil && refs == 0 && a.Origin == "upload" {
		_ = os.Remove(filepath.Join(artifactDir(s.E.DataDir), a.SHA256))
	}
	writeJSON(w, map[string]bool{"deleted": true})
}
