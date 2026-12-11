package telemetry

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/redrix-dev/theseus/internal/store"
)

// Incremental collection: a collector tails one line-oriented file inside the
// inbox directory. The inbox is where an export pipeline (a log shipper, a
// scheduled wevtutil, a mounted volume) drops files; THESEUS only reads it.
// Nothing here opens a network connection or touches a monitored host.

// MaxPollBytes bounds one poll's read. A source cannot make a poll unbounded.
const MaxPollBytes = 8 << 20

// LineFormats are the formats a collector can tail: one record per line.
var LineFormats = map[string]func(ref string, raw []byte) RawItem{
	"jsonl":    objectItem,
	"journald": journaldItem,
	"osquery":  osqueryItem,
	"zeek":     func(ref string, raw []byte) RawItem { return zeekItem(ref, raw, "") },
}

// LineFormatIDs lists them in a stable order.
func LineFormatIDs() []string {
	out := make([]string, 0, len(LineFormats))
	for _, id := range FormatIDs {
		if _, ok := LineFormats[id]; ok {
			out = append(out, id)
		}
	}
	for id := range LineFormats {
		if !containsFold(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// CollectorDescriptor is what a tailing collector declares.
func CollectorDescriptor(format string) Descriptor {
	return Descriptor{
		ID: "collect:" + format, Name: "Inbox tail (" + format + ")", Kind: "live",
		Categories:  []string{"as for the " + format + " importer"},
		Queries:     fileQueries,
		Collection:  "incremental: each poll reads complete lines appended since the last committed offset; the offset and the records commit together",
		Retention:   "only what the file still holds when polled; a rotated file is re-read from its start (duplicates are skipped by digest); lines removed before a poll were never seen",
		Constraints: "line-oriented formats only; a partial last line waits for its newline",
		Pagination:  fmt.Sprintf("at most %d bytes per poll; the rest is read on the next poll", MaxPollBytes),
		RateLimit:   "one poll per scheduler tick per collector",
		Auth:        "none: a file inside the inbox directory, read with the server's own file permissions",
		Permissions: "read of one file inside the inbox root; paths outside it are refused, symlinks included",
		Validated:   "exercised by tests against synthetic files on the local filesystem; not exercised against a production log shipper",
	}
}

// InboxPath resolves a collector path against the inbox root and refuses
// anything that is absolute, climbs out, or resolves (through symlinks)
// outside the root.
func InboxPath(root, rel string) (string, error) {
	if root == "" {
		return "", errors.New("no inbox directory is configured")
	}
	if rel == "" || filepath.IsAbs(rel) || strings.HasPrefix(rel, `\`) || strings.Contains(rel, ":") {
		return "", fmt.Errorf("collector path %q must be relative to the inbox", rel)
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("collector path %q leaves the inbox", rel)
	}
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("inbox: %w", err)
	}
	full := filepath.Join(rootReal, clean)
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", fmt.Errorf("collector path %q: %w", rel, err)
	}
	if r, err := filepath.Rel(rootReal, real); err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) || filepath.IsAbs(r) {
		return "", fmt.Errorf("collector path %q resolves outside the inbox", rel)
	}
	return real, nil
}

// PollCollector reads what was appended since the collector's offset and
// commits it. A failure is recorded on the collector (and journaled when it is
// new); the offset does not move.
func PollCollector(db *store.DB, inbox string, c store.Collector, nowMS int64) (int, error) {
	res, err := readAppended(inbox, c)
	res.At = nowMS
	if err != nil {
		res = store.CollectResult{Err: err.Error(), At: nowMS}
	}
	added, cerr := db.CommitCollect(c, res)
	if cerr != nil {
		return 0, cerr
	}
	return added, err
}

func readAppended(inbox string, c store.Collector) (store.CollectResult, error) {
	parse, ok := LineFormats[c.Format]
	if !ok {
		return store.CollectResult{}, fmt.Errorf("format %q cannot be tailed", c.Format)
	}
	path, err := InboxPath(inbox, c.Path)
	if err != nil {
		return store.CollectResult{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return store.CollectResult{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return store.CollectResult{}, err
	}
	if !st.Mode().IsRegular() {
		return store.CollectResult{}, fmt.Errorf("%s is not a regular file", c.Path)
	}
	offset, lines := c.Offset, c.Lines
	if st.Size() < offset {
		// Rotated or truncated: read the new file from its start. Records
		// already held are skipped as duplicates by digest.
		offset, lines = 0, 0
	}
	res := store.CollectResult{NewOffset: offset, NewLines: lines}
	if st.Size() == offset {
		return res, nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return res, err
	}
	buf, err := io.ReadAll(io.LimitReader(f, MaxPollBytes))
	if err != nil {
		return res, err
	}
	end := bytes.LastIndexByte(buf, '\n')
	if end < 0 {
		if len(buf) >= MaxPollBytes {
			return res, fmt.Errorf("a line at offset %d is longer than %d bytes; the collector cannot advance past it", offset, MaxPollBytes)
		}
		return res, nil // a partial line: wait for its newline
	}
	chunk := buf[:end+1]
	for len(chunk) > 0 {
		i := bytes.IndexByte(chunk, '\n')
		raw := bytes.TrimRight(chunk[:i], "\r")
		chunk = chunk[i+1:]
		lines++
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		ref := fmt.Sprintf("%s line %d", c.Path, lines)
		if len(raw) > MaxRecordBytes {
			res.Rejected = append(res.Rejected, store.Rejected{Ref: ref, Reason: fmt.Sprintf("record is %d bytes, over the %d-byte limit", len(raw), MaxRecordBytes)})
			continue
		}
		it := parse(ref, append([]byte(nil), raw...))
		if it.Err != nil {
			res.Rejected = append(res.Rejected, store.Rejected{Ref: ref, Reason: it.Err.Error()})
			continue
		}
		res.Records = append(res.Records, Normalize(it))
	}
	res.NewOffset, res.NewLines = offset+int64(end+1), lines
	return res, nil
}

// ValidSourceName reports whether a source name is acceptable (the same rule
// as an import: it becomes part of every evidence id).
func ValidSourceName(name string) bool { return sourceName.MatchString(name) }
