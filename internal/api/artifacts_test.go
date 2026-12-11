package api

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/redrix-dev/theseus/internal/config"
	"github.com/redrix-dev/theseus/internal/store"
)

func uploadFile(t *testing.T, s *Server, projectID string, claimID int64, name string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(body); err != nil {
		t.Fatal(err)
	}
	mw.Close()
	req := httptest.NewRequest("POST", "/api/projects/"+projectID+"/claims/"+itoa(claimID)+"/artifacts", &buf)
	req.Host = "127.0.0.1:8790"
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// Attaching is idempotent by content: the same bytes are stored once, and the
// blob goes when the last reference does. Mutation: delete on the first delete
// and the shared-hash case fails.
func TestArtifactsAreContentAddressed(t *testing.T) {
	s := newServer(t)
	if err := s.E.Cfg.Update(func(a *config.App) error {
		a.Projects = []config.Project{{ID: "w", Name: "p"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c := store.Claim{ProjectID: "w", ThreadID: "t", Claim: "the version is 1.0.82.0", Confidence: "observed", Source: "operator"}
	if err := s.E.DB.AddClaim(&c); err != nil {
		t.Fatal(err)
	}
	body := []byte("CorsairLLAccess64.sys 1.0.82.0\n")

	rec := uploadFile(t, s, "w", c.ID, "version.txt", body)
	if rec.Code != 200 {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	var first store.Artifact
	if err := json.Unmarshal(rec.Body.Bytes(), &first); err != nil {
		t.Fatal(err)
	}
	if first.Size != int64(len(body)) || first.SHA256 == "" || first.Origin != "upload" {
		t.Fatalf("artifact: %+v", first)
	}
	blob := filepath.Join(s.E.DataDir, "artifacts", first.SHA256)
	if b, err := os.ReadFile(blob); err != nil || !bytes.Equal(b, body) {
		t.Fatalf("blob: %v %q", err, b)
	}

	// The same bytes attached to a second claim share one file.
	c2 := store.Claim{ProjectID: "w", ThreadID: "t", Claim: "same file, another claim", Confidence: "observed", Source: "operator"}
	if err := s.E.DB.AddClaim(&c2); err != nil {
		t.Fatal(err)
	}
	rec = uploadFile(t, s, "w", c2.ID, "copy.txt", body)
	if rec.Code != 200 {
		t.Fatalf("second upload: %d %s", rec.Code, rec.Body)
	}
	var second store.Artifact
	_ = json.Unmarshal(rec.Body.Bytes(), &second)
	if second.SHA256 != first.SHA256 {
		t.Fatalf("same content must hash the same: %s vs %s", first.SHA256, second.SHA256)
	}

	// Deleting one reference keeps the blob; deleting the last removes it.
	for _, id := range []int64{first.ID, second.ID} {
		req := httptest.NewRequest("DELETE", "/api/projects/w/artifacts/"+itoa(id), nil)
		req.Host = "127.0.0.1:8790"
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("delete %d: %d %s", id, rec.Code, rec.Body)
		}
		if id == first.ID {
			if _, err := os.Stat(blob); err != nil {
				t.Fatalf("the blob must survive while another claim references it: %v", err)
			}
		}
	}
	if _, err := os.Stat(blob); !os.IsNotExist(err) {
		t.Fatalf("the blob must go with its last reference, stat err = %v", err)
	}
}

// A hash-only attachment is accepted and never pretends to have bytes.
func TestHashOnlyArtifact(t *testing.T) {
	s := newServer(t)
	if err := s.E.Cfg.Update(func(a *config.App) error {
		a.Projects = []config.Project{{ID: "w", Name: "p"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c := store.Claim{ProjectID: "w", ThreadID: "t", Claim: "x", Confidence: "observed", Source: "operator"}
	if err := s.E.DB.AddClaim(&c); err != nil {
		t.Fatal(err)
	}
	body := `{"sha256":"` + strings.Repeat("cd", 32) + `","name":"log.etl"}`
	req := httptest.NewRequest("POST", "/api/projects/w/claims/"+itoa(c.ID)+"/artifacts", strings.NewReader(body))
	req.Host = "127.0.0.1:8790"
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("hash upload: %d %s", rec.Code, rec.Body)
	}
	var a store.Artifact
	_ = json.Unmarshal(rec.Body.Bytes(), &a)
	if a.Origin != "hash" || a.Size != 0 {
		t.Fatalf("hash artifact: %+v", a)
	}
	// There is no blob to serve, and that is a 404 rather than an empty file.
	req = httptest.NewRequest("GET", "/api/projects/w/artifacts/"+itoa(a.ID)+"/blob", nil)
	req.Host = "127.0.0.1:8790"
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("hash-only blob: %d %s", rec.Code, rec.Body)
	}
}
