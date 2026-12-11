package telemetry

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Format adapters (Phase D). Each reads one documented export format and
// declares an explicit mapping onto the normalized fields (RawItem.Mapped).
// The generic aliases are not applied to these formats: a Zeek http.log's
// "host" is the HTTP Host header, not the endpoint, and guessing would put it
// in the wrong column. A field the mapping does not name stays empty; the raw
// record keeps everything.
//
// Every sample these adapters were tested against is synthetic, written from
// the format's documentation. None has been run against a real instance's
// output; each descriptor says so.

func formatDescriptor(id, name string, categories []string, constraints, validated string) Descriptor {
	d := fileDescriptor(id, name, validated)
	d.Categories = categories
	if constraints != "" {
		d.Constraints += "; " + constraints
	}
	return d
}

const syntheticOnly = "exercised by tests against synthetic samples written from the format's documentation; not exercised against output from a real "

// lines calls fn for each non-empty line with its 1-based number, the exact
// bytes (without the newline or a trailing CR) and the byte span in data.
func lines(data []byte, fn func(n int, raw []byte, start, end int)) {
	n, off := 0, 0
	for off < len(data) {
		n++
		i := bytes.IndexByte(data[off:], '\n')
		end := len(data)
		if i >= 0 {
			end = off + i
		}
		raw := bytes.TrimRight(data[off:end], "\r")
		if len(bytes.TrimSpace(raw)) > 0 {
			fn(n, raw, off, off+len(raw))
		}
		off = end + 1
	}
}

// ---- Zeek ----

type zeekImporter struct{}

func (zeekImporter) Descriptor() Descriptor {
	return formatDescriptor("zeek", "Zeek logs (conn, dns, http, ssl, files): TSV with its #fields header, or JSON lines",
		[]string{"network_connection (conn)", "dns_query (dns)", "http_request (http)", "tls_session (ssl)", "file_transfer (files)"},
		"Zeek observes the network, not endpoints: records carry addresses but no host name, so a host-restricted scope excludes them",
		syntheticOnly+"Zeek sensor")
}

func (zeekImporter) Parse(data []byte, emit func(RawItem)) error {
	var fields []string
	sep, unset, empty, path := "\t", "-", "(empty)", ""
	lines(data, func(n int, raw []byte, _, _ int) {
		ref := fmt.Sprintf("line %d", n)
		s := string(raw)
		if strings.HasPrefix(s, "#") {
			key, val, _ := strings.Cut(s, " ")
			if key != "#separator" {
				key, val, _ = strings.Cut(s, sep)
			}
			switch key {
			case "#separator":
				sep = unescapeZeek(val)
			case "#fields":
				fields = strings.Split(val, sep)
			case "#path":
				path = val
			case "#unset_field":
				unset = val
			case "#empty_field":
				empty = val
			}
			return // header metadata, not an event
		}
		if raw[0] == '{' {
			emit(zeekItem(ref, raw, ""))
			return
		}
		it := RawItem{Ref: ref, Raw: append([]byte(nil), raw...)}
		if fields == nil {
			it.Err = errors.New("a Zeek TSV line before any #fields header")
			emit(it)
			return
		}
		vals := strings.Split(s, sep)
		if len(vals) != len(fields) {
			it.Err = fmt.Errorf("%d values for %d #fields", len(vals), len(fields))
			emit(it)
			return
		}
		it.Fields = map[string]string{}
		for i, k := range fields {
			if v := vals[i]; v != unset && v != empty {
				it.Fields[strings.ToLower(k)] = v
			}
		}
		it.Mapped = zeekMap(it.Fields, path)
		emit(it)
	})
	return nil
}

// zeekItem reads one Zeek JSON line (the collector uses it too).
func zeekItem(ref string, raw []byte, path string) RawItem {
	if len(raw) == 0 || raw[0] != '{' {
		return RawItem{Ref: ref, Raw: append([]byte(nil), raw...), Err: errors.New("not a Zeek JSON line (TSV logs need their #fields header: import the whole file)")}
	}
	it := objectItem(ref, raw)
	if it.Err == nil {
		if path == "" {
			path = it.Fields["_path"]
		}
		it.Mapped = zeekMap(it.Fields, path)
	}
	return it
}

func unescapeZeek(s string) string {
	if strings.HasPrefix(s, `\x`) && len(s) == 4 {
		if b, err := hex.DecodeString(s[2:]); err == nil {
			return string(b)
		}
	}
	return s
}

// zeekInfer names the log from its fields when no #path or _path says so.
// Each test is a field only that log defines.
func zeekInfer(f map[string]string) string {
	switch {
	case f["query"] != "" || f["qtype_name"] != "":
		return "dns"
	case f["method"] != "" || f["uri"] != "":
		return "http"
	case f["server_name"] != "" || f["ja3"] != "" || f["cipher"] != "":
		return "ssl"
	case f["fuid"] != "" && f["uid"] == "":
		return "files"
	case f["conn_state"] != "" || f["orig_bytes"] != "" || f["history"] != "":
		return "conn"
	}
	return ""
}

func zeekMap(f map[string]string, path string) map[string]string {
	if path == "" {
		path = zeekInfer(f)
	}
	m := map[string]string{"provider": "zeek", "time": f["ts"], "orig_id": f["uid"],
		"src_ip": f["id.orig_h"], "src_port": f["id.orig_p"], "dst_ip": f["id.resp_h"], "dst_port": f["id.resp_p"]}
	if path != "" {
		m["provider"] = "zeek:" + path
	}
	switch path {
	case "conn":
		m["category"] = "network_connection"
	case "dns":
		m["category"], m["dst_host"] = "dns_query", f["query"]
	case "http":
		m["category"], m["dst_host"] = "http_request", f["host"]
	case "ssl":
		m["category"], m["dst_host"] = "tls_session", f["server_name"]
	case "files":
		m["category"], m["hash"], m["file"], m["orig_id"] = "file_transfer", f["sha256"], f["filename"], f["fuid"]
		if m["hash"] == "" {
			m["hash"] = f["md5"]
		}
	}
	return m
}

// ---- journald (journalctl -o json) ----

type journaldImporter struct{}

func (journaldImporter) Descriptor() Descriptor {
	return formatDescriptor("journald", "systemd journal export (journalctl -o json, one entry per line)",
		[]string{"logon / logon_failed (sshd Accepted/Failed lines only)", "none for other entries: the message text is kept, not interpreted"},
		"user names are read only from sshd authentication lines; _UID is numeric and is not resolved to a name",
		syntheticOnly+"journal")
}

func (journaldImporter) Parse(data []byte, emit func(RawItem)) error {
	lines(data, func(n int, raw []byte, _, _ int) { emit(journaldItem(fmt.Sprintf("line %d", n), raw)) })
	return nil
}

var sshdAuth = regexp.MustCompile(`^(Accepted|Failed) (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)`)

func journaldItem(ref string, raw []byte) RawItem {
	it := objectItem(ref, raw)
	if it.Err != nil {
		return it
	}
	f := it.Fields
	ident := f["syslog_identifier"]
	if ident == "" {
		ident = f["_comm"]
	}
	m := map[string]string{"host": f["_hostname"], "image": f["_exe"], "cmd": f["_cmdline"], "pid": f["_pid"],
		"orig_id": f["__cursor"], "time": f["__realtime_timestamp"], "provider": "journald"}
	if ident != "" {
		m["provider"] = "journald:" + ident
	}
	if ident == "sshd" {
		if g := sshdAuth.FindStringSubmatch(f["message"]); g != nil {
			m["category"] = "logon"
			if g[1] == "Failed" {
				m["category"] = "logon_failed"
			}
			m["user"], m["src_ip"], m["src_port"] = g[3], g[4], g[5]
		}
	}
	it.Mapped = m
	return it
}

// ---- auditd (/var/log/audit/audit.log, raw format) ----

type auditdImporter struct{}

func (auditdImporter) Descriptor() Descriptor {
	return formatDescriptor("auditd", "Linux audit log (raw audit.log lines; consecutive lines of one event become one record)",
		[]string{"process_creation (execve SYSCALL/EXECVE)", "logon / logon_failed (USER_LOGIN)"},
		"lines of one event that are not consecutive in the file become separate records with the same original id; user names come only from enriched (log_format=ENRICHED) fields or acct=; x86_64 and i386 execve syscall numbers only",
		syntheticOnly+"auditd")
}

var auditStamp = regexp.MustCompile(`^(?:node=(\S+) )?type=(\S+) msg=audit\((\d+(?:\.\d+)?):(\d+)\): ?`)

func (auditdImporter) Parse(data []byte, emit func(RawItem)) error {
	type group struct {
		key, node, ts, serial string
		first, last           int
		start, end            int
		recs                  []map[string]string
		types                 []string
	}
	var g *group
	flush := func() {
		if g == nil {
			return
		}
		ref := fmt.Sprintf("line %d", g.first)
		if g.last != g.first {
			ref = fmt.Sprintf("lines %d-%d", g.first, g.last)
		}
		raw := append([]byte(nil), bytes.TrimRight(data[g.start:g.end], "\r")...)
		it := RawItem{Ref: ref, Raw: raw, Fields: map[string]string{}}
		if len(raw) > MaxRecordBytes {
			it.Err = fmt.Errorf("record is %d bytes, over the %d-byte limit", len(raw), MaxRecordBytes)
			it.Fields = nil
		} else {
			for i, t := range g.types {
				for k, v := range g.recs[i] {
					it.Fields[strings.ToLower(t)+"."+k] = v
				}
			}
			it.Mapped = auditMap(g.node, g.ts, g.serial, g.types, it.Fields)
		}
		emit(it)
		g = nil
	}
	lines(data, func(n int, raw []byte, start, end int) {
		s := string(raw)
		mt := auditStamp.FindStringSubmatch(s)
		if mt == nil {
			flush()
			emit(RawItem{Ref: fmt.Sprintf("line %d", n), Raw: append([]byte(nil), raw...), Err: errors.New("not an audit record: no type=… msg=audit(time:serial) prefix")})
			return
		}
		key := mt[1] + "|" + mt[3] + ":" + mt[4]
		if g != nil && g.key != key {
			flush()
		}
		if g == nil {
			g = &group{key: key, node: mt[1], ts: mt[3], serial: mt[4], first: n, start: start}
		}
		g.last, g.end = n, end
		g.types = append(g.types, mt[2])
		g.recs = append(g.recs, auditFields(s[len(mt[0]):]))
	})
	flush()
	return nil
}

// auditFields reads key=value pairs. Values are "quoted", 'quoted' (a nested
// msg='…' whose pairs are read too), or bare. Enriched fields follow a 0x1d
// separator in upper case and are stored as enriched.<key>.
func auditFields(s string) map[string]string {
	out := map[string]string{}
	plain, enriched, _ := strings.Cut(s, "\x1d")
	readPairs(plain, "", out)
	readPairs(enriched, "enriched.", out)
	return out
}

func readPairs(s, prefix string, out map[string]string) {
	for {
		s = strings.TrimLeft(s, " ")
		if s == "" {
			return
		}
		eq := strings.IndexByte(s, '=')
		if eq <= 0 || strings.ContainsAny(s[:eq], " '\"") {
			// Not a pair: skip one token.
			if i := strings.IndexByte(s, ' '); i >= 0 {
				s = s[i+1:]
				continue
			}
			return
		}
		k := strings.ToLower(s[:eq])
		rest := s[eq+1:]
		var v string
		switch {
		case strings.HasPrefix(rest, `"`):
			end := strings.IndexByte(rest[1:], '"')
			if end < 0 {
				v, rest = rest[1:], ""
			} else {
				v, rest = rest[1:1+end], rest[2+end:]
			}
		case strings.HasPrefix(rest, "'"):
			end := strings.IndexByte(rest[1:], '\'')
			inner := rest[1:]
			if end >= 0 {
				inner, rest = rest[1:1+end], rest[2+end:]
			} else {
				rest = ""
			}
			readPairs(inner, prefix, out)
			v = inner
		default:
			if i := strings.IndexByte(rest, ' '); i >= 0 {
				v, rest = rest[:i], rest[i:]
			} else {
				v, rest = rest, ""
			}
			v = decodeAuditHex(v)
		}
		if _, dup := out[prefix+k]; !dup {
			out[prefix+k] = v
		}
		s = rest
	}
}

// decodeAuditHex decodes the bare hex auditd writes for values containing
// spaces or non-printable bytes. Only even-length all-hex values that decode
// to printable UTF-8 are decoded; anything else is kept as written.
func decodeAuditHex(v string) string {
	if len(v) < 2 || len(v)%2 != 0 {
		return v
	}
	for _, c := range v {
		if !strings.ContainsRune("0123456789ABCDEF", c) {
			return v // auditd writes upper-case hex; lower case is a plain value
		}
	}
	b, err := hex.DecodeString(v)
	if err != nil || !utf8.Valid(b) {
		return v
	}
	for _, c := range string(b) {
		if c < 0x20 && c != '\t' {
			return v
		}
	}
	return string(b)
}

func auditMap(node, ts, serial string, types []string, f map[string]string) map[string]string {
	m := map[string]string{"host": node, "time": ts, "orig_id": ts + ":" + serial, "provider": "auditd"}
	has := func(t string) bool {
		for _, x := range types {
			if x == t {
				return true
			}
		}
		return false
	}
	m["code"] = strings.Join(types, "+")
	if has("SYSCALL") {
		m["pid"], m["ppid"], m["image"] = f["syscall.pid"], f["syscall.ppid"], f["syscall.exe"]
		if u := f["syscall.enriched.auid"]; u != "" && u != "unset" {
			m["user"] = u
		}
		sc, arch := f["syscall.syscall"], f["syscall.arch"]
		if f["syscall.enriched.syscall"] == "execve" || (arch == "c000003e" && sc == "59") || (arch == "40000003" && sc == "11") || has("EXECVE") {
			m["category"] = "process_creation"
		}
	}
	if has("EXECVE") {
		n, _ := strconv.Atoi(f["execve.argc"])
		var args []string
		for i := 0; i < n && i < 256; i++ {
			a := f[fmt.Sprintf("execve.a%d", i)]
			if a == "(null)" {
				a = ""
			}
			args = append(args, a)
		}
		m["cmd"] = strings.Join(args, " ")
	}
	if has("USER_LOGIN") {
		res := f["user_login.res"]
		switch res {
		case "success":
			m["category"] = "logon"
		case "failed":
			m["category"] = "logon_failed"
		}
		if a := f["user_login.acct"]; a != "" && a != "?" {
			m["user"] = a
		} else if u := f["user_login.enriched.auid"]; u != "" && u != "unset" {
			m["user"] = u
		}
		if a := f["user_login.addr"]; a != "" && a != "?" {
			m["src_ip"] = a
		}
		if m["pid"] == "" {
			m["pid"] = f["user_login.pid"]
		}
		if m["image"] == "" {
			m["image"] = f["user_login.exe"]
		}
	}
	return m
}

// ---- osquery (differential results log) ----

type osqueryImporter struct{}

func (osqueryImporter) Descriptor() Descriptor {
	return formatDescriptor("osquery", "osquery differential results log (osqueryd.results.log, one row change per line)",
		[]string{"process_creation (process_events execve)", "process_observed (a process row added)", "network_connection (rows with remote_address)", "file_event (rows with target_path)"},
		"snapshot result lines are refused (one line holds many rows); for state tables the time is when osquery observed the change, not when it happened; a removed row has no category",
		syntheticOnly+"osqueryd")
}

func (osqueryImporter) Parse(data []byte, emit func(RawItem)) error {
	lines(data, func(n int, raw []byte, _, _ int) { emit(osqueryItem(fmt.Sprintf("line %d", n), raw)) })
	return nil
}

func osqueryItem(ref string, raw []byte) RawItem {
	it := objectItem(ref, raw)
	if it.Err != nil {
		return it
	}
	f := it.Fields
	if _, snap := f["snapshot"]; snap || f["action"] == "snapshot" {
		it.Err, it.Fields = errors.New("a snapshot result line holds many rows in one record; export differential (event) results"), nil
		return it
	}
	c := func(k string) string { return f["columns."+k] }
	m := map[string]string{"host": f["hostidentifier"], "time": f["unixtime"], "provider": "osquery", "code": f["action"],
		"pid": c("pid"), "ppid": c("parent"), "image": c("path"), "cmd": c("cmdline"), "user": c("username"),
		"dst_ip": c("remote_address"), "dst_port": c("remote_port"), "src_ip": c("local_address"), "src_port": c("local_port"),
		"file": c("target_path"), "hash": c("sha256")}
	if f["name"] != "" {
		m["provider"] = "osquery:" + f["name"]
	}
	if t := c("time"); isDigits(t) && f["action"] == "added" {
		m["time"] = t // evented tables carry the event's own time
	}
	if f["action"] != "removed" {
		sc := c("syscall")
		switch {
		case sc == "execve" || sc == "execveat":
			m["category"] = "process_creation"
		case c("remote_address") != "":
			m["category"] = "network_connection"
		case c("target_path") != "":
			m["category"] = "file_event"
		case c("pid") != "" && c("path") != "":
			m["category"] = "process_observed"
		}
	}
	it.Mapped = m
	return it
}

// ---- Get-WinEvent JSON ----

type winEventJSONImporter struct{}

func (winEventJSONImporter) Descriptor() Descriptor {
	return formatDescriptor("winevent-json", "Windows events from Get-WinEvent | ConvertTo-Json (array, single object, or one object per line), with the rendered Message read into fields",
		[]string{"as for Sysmon, Windows Security (4624/4625/4688 mapped field by field) and Service Control Manager 7045; other providers keep only host, code, provider, record id and time"},
		"fields come from the rendered Message text, which depends on the exporting machine's locale: only English (en-US) rendering is understood",
		syntheticOnly+"Windows host")
}

func (winEventJSONImporter) Parse(data []byte, emit func(RawItem)) error {
	trim := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(trim) > 0 && trim[0] == '[' {
		return jsonArrayImporter{}.Parse(trim, func(it RawItem) { emit(winEventMapped(it)) })
	}
	var one json.RawMessage
	if json.Unmarshal(trim, &one) == nil && len(trim) > 0 && trim[0] == '{' {
		emit(winEventMapped(objectItem("element 1", trim)))
		return nil
	}
	return jsonlImporter{}.Parse(data, func(it RawItem) { emit(winEventMapped(it)) })
}

// winMessage reads a rendered event message into keys. "Key: value" lines
// at the left margin are unqualified; tab-indented lines under a "Section:"
// header are section.key. Keys are lower case without spaces.
func winMessage(msg string) map[string]string {
	out := map[string]string{}
	section := ""
	norm := func(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), "")) }
	for _, line := range strings.Split(msg, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		indented := strings.HasPrefix(line, "\t") || strings.HasPrefix(line, " ")
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if v == "" && !indented {
			section = norm(k)
			continue
		}
		key := norm(k)
		if indented && section != "" {
			key = section + "." + key
		}
		if v == "-" {
			v = ""
		}
		if _, dup := out[key]; !dup {
			out[key] = v
		}
	}
	return out
}

func winEventMapped(it RawItem) RawItem {
	if it.Err != nil {
		return it
	}
	f := it.Fields
	m := map[string]string{"host": f["machinename"], "code": f["id"], "provider": f["providername"], "orig_id": f["recordid"], "time": f["timecreated"]}
	msg := winMessage(f["message"])
	for k, v := range msg {
		it.Fields["message."+k] = v
	}
	p := strings.ToLower(m["provider"])
	switch {
	case strings.Contains(p, "sysmon"):
		for canon, k := range map[string]string{"pid": "processid", "ppid": "parentprocessid", "image": "image", "cmd": "commandline",
			"pimage": "parentimage", "pcmd": "parentcommandline", "user": "user", "file": "targetfilename", "registry": "targetobject",
			"dst_ip": "destinationip", "dst_port": "destinationport", "src_ip": "sourceip", "src_port": "sourceport", "hash": "hashes"} {
			m[canon] = msg[k]
		}
		m["dst_host"] = msg["queryname"]
		if m["dst_host"] == "" {
			m["dst_host"] = msg["destinationhostname"]
		}
		m["category"] = sysmonCategories[m["code"]]
	case strings.Contains(p, "security-auditing"):
		m["category"] = securityCategories[m["code"]]
		m["user"] = msg["subject.accountname"]
		if m["user"] == "" {
			m["user"] = msg["creatorsubject.accountname"]
		}
		switch m["code"] {
		case "4688":
			m["pid"], m["ppid"] = msg["processinformation.newprocessid"], msg["processinformation.creatorprocessid"]
			m["image"], m["pimage"] = msg["processinformation.newprocessname"], msg["processinformation.creatorprocessname"]
			m["cmd"] = msg["processinformation.processcommandline"]
		case "4624":
			m["user"] = msg["newlogon.accountname"]
			m["src_ip"], m["src_port"] = msg["networkinformation.sourcenetworkaddress"], msg["networkinformation.sourceport"]
		case "4625":
			m["user"] = msg["accountforwhichlogonfailed.accountname"]
			m["src_ip"], m["src_port"] = msg["networkinformation.sourcenetworkaddress"], msg["networkinformation.sourceport"]
		}
	case strings.Contains(p, "service control manager") && m["code"] == "7045":
		m["category"], m["image"] = "service_installed", msg["servicefilename"]
	}
	it.Mapped = m
	return it
}
