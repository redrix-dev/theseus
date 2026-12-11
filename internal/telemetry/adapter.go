// Package telemetry acquires defensive telemetry as evidence and serves it to
// agents through read-only, broker-checked tools.
//
// Acquisition, normalization, storage and querying are separate steps:
//
//	adapter (parse / live query)  →  RawItem (original bytes + fields)
//	normalize                     →  store.EvRecord (raw kept, projection beside it)
//	store.ImportEvidence          →  one transaction: source, records, grant, journal
//	Tools + broker                →  structured queries an agent may run, scoped
//
// Nothing here executes anything, writes anywhere but the evidence store, or
// opens a network connection. Live sources are a declared contract
// (LiveSource) with no implementation in this release.
package telemetry

import (
	"context"
	"time"
)

// Descriptor is what an adapter declares about itself. Every field is shown to
// the operator and to agents (through ev_sources) so a limitation is visible
// where the evidence is used, not only in documentation.
type Descriptor struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Kind        string   `json:"kind"` // "import" (historical file) | "live" (ongoing read-only queries)
	Categories  []string `json:"categories"`
	Queries     []string `json:"queries"`     // the ev_ tools that work against it
	Collection  string   `json:"collection"`  // how records arrive and when they were collected
	Retention   string   `json:"retention"`   // what the source can and cannot have kept
	Constraints string   `json:"constraints"` // query capability limits
	Pagination  string   `json:"pagination"`
	RateLimit   string   `json:"rate_limit"`
	Auth        string   `json:"auth"`
	Permissions string   `json:"permissions"` // the explicit permission scope it needs
	// Validated states what has actually been exercised. An adapter whose
	// support is not exercised says so here; the UI and ev_sources print it.
	Validated string `json:"validated"`
}

// RawItem is one input item as an adapter read it: the exact original bytes,
// a stable reference to where they were in the input, and the fields the
// adapter could read. Err marks an item that could not be read; it is kept as
// a rejection, never dropped.
type RawItem struct {
	Ref    string
	Raw    []byte
	Fields map[string]string // lowercase, dot-flattened keys
	// Mapped, when set, is the adapter's explicit mapping onto normalized
	// field names (host, user, image, cmd, pimage, pcmd, file, hash, src_ip,
	// src_port, dst_ip, dst_port, dst_host, registry, code, provider, orig_id,
	// category, pid, ppid, time). The generic aliases are then not consulted:
	// a field the mapping leaves out stays empty.
	Mapped map[string]string
	Err    error
}

// Importer parses a historical export.
type Importer interface {
	Descriptor() Descriptor
	Parse(data []byte, emit func(RawItem)) error
}

// Health is a live source's state at a point in time.
type Health struct {
	Available bool      `json:"available"`
	CheckedAt time.Time `json:"checked_at"`
	Detail    string    `json:"detail"`
	// Watermark is the newest event time the source has returned; queries
	// after it have not been answered yet. A watermark that stops moving is
	// an outage, not an absence of activity.
	Watermark time.Time `json:"watermark"`
}

// LiveQuery is a structured read-only query against a live source.
type LiveQuery struct {
	Category string
	Hosts    []string
	From, To time.Time
	Limit    int
}

// LiveSource is the contract for ongoing read-only queries (Wazuh, osquery,
// journald, Zeek, SIEM APIs). No implementation ships in this release: an
// adapter is claimed only once it has been exercised against a real or
// laboratory instance.
type LiveSource interface {
	Descriptor() Descriptor
	Health(ctx context.Context) Health
	// Query returns items after cursor and the next cursor. It must not
	// change anything at the source.
	Query(ctx context.Context, q LiveQuery, cursor string) ([]RawItem, string, error)
}

var fileQueries = []string{"ev_sources", "ev_query", "ev_get", "ev_process_tree", "ev_timeline"}

func fileDescriptor(id, name, validated string) Descriptor {
	return Descriptor{
		ID: id, Name: name, Kind: "import",
		Categories:  []string{"any; category is derived from provider and event code where known (Sysmon, Windows Security, Service Control Manager) or read from a category field"},
		Queries:     fileQueries,
		Collection:  "historical: a file exported by the operator and uploaded; the harness never collects from hosts",
		Retention:   "only what the export contains: events outside the exported time range or channels were never seen and are not absent",
		Constraints: "structured filters on normalized fields, substring match on image, command line, file path and registry key; no free-form query language",
		Pagination:  "offset paging, at most 50 records per call",
		RateLimit:   "per-agent query budget per run; no external calls",
		Auth:        "none: the file is uploaded through the local API by the operator",
		Permissions: "read of the uploaded file only",
		Validated:   validated,
	}
}

// Importers are the formats this build can import, by format id.
var Importers = map[string]Importer{
	"jsonl": jsonlImporter{},
	"json":  jsonArrayImporter{},
	"csv":   csvImporter{},
	"xml":   xmlImporter{},

	"winevent-json": winEventJSONImporter{},
	"zeek":          zeekImporter{},
	"journald":      journaldImporter{},
	"auditd":        auditdImporter{},
	"osquery":       osqueryImporter{},
}

// FormatIDs lists the importable formats in a stable order.
var FormatIDs = []string{"jsonl", "json", "csv", "xml", "winevent-json", "zeek", "journald", "auditd", "osquery"}
