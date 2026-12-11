package telemetry

import (
	"strconv"
	"strings"
	"time"

	"github.com/redrix-dev/theseus/internal/store"
)

// Field aliases, lowercased and dot-flattened, in preference order. The first
// key present wins. Nothing is inferred beyond these names: a field no alias
// matches stays empty, and the raw record still holds it.
var (
	hostKeys      = []string{"system.computer", "computer", "host.name", "hostname", "host", "machinename", "agent.hostname", "devicename", "device_name"}
	userKeys      = []string{"user.name", "user", "username", "user_name", "targetusername", "subjectusername", "accountname", "system.security.userid"}
	imageKeys     = []string{"image", "process.executable", "newprocessname", "process.image", "process_path", "exe", "imagepath"}
	cmdKeys       = []string{"commandline", "process.command_line", "command_line", "cmdline"}
	pimageKeys    = []string{"parentimage", "process.parent.executable", "parentprocessname", "parent_image"}
	pcmdKeys      = []string{"parentcommandline", "process.parent.command_line", "parent_command_line"}
	fileKeys      = []string{"targetfilename", "file.path", "file_path", "filename", "objectname"}
	hashKeys      = []string{"hashes", "file.hash.sha256", "process.hash.sha256", "sha256", "hash"}
	srcIPKeys     = []string{"sourceip", "source.ip", "src_ip", "srcip", "ipaddress"}
	srcPortKeys   = []string{"sourceport", "source.port", "src_port", "ipport"}
	dstIPKeys     = []string{"destinationip", "destination.ip", "dst_ip", "dstip"}
	dstPortKeys   = []string{"destinationport", "destination.port", "dst_port", "dstport"}
	dstHostKeys   = []string{"destinationhostname", "destination.domain", "queryname", "dns.question.name", "dst_host"}
	regKeys       = []string{"targetobject", "registry.path", "registry_key"}
	codeKeys      = []string{"system.eventid", "eventid", "event.code", "event_id", "eventcode"}
	providerKeys  = []string{"system.provider.name", "provider", "provider.name", "providername", "event.provider", "providername"}
	origIDKeys    = []string{"system.eventrecordid", "eventrecordid", "recordid", "record_id", "event.id"}
	categoryKeys  = []string{"category", "event.category", "event_category"}
	explicitTimes = []string{"system.timecreated.systemtime", "@timestamp", "timestamp", "time", "timecreated", "eventtime", "event.created", "_time", "ts"}
)

func first(f map[string]string, keys []string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(f[k]); v != "" {
			return v
		}
	}
	return ""
}

// Normalize builds the normalized projection of one item. raw is kept
// byte-for-byte; the digest is over raw. Fields that the item does not carry
// stay empty: a missing value is never filled in.
func Normalize(it RawItem) store.EvRecord {
	f := it.Fields
	r := store.EvRecord{
		RawRef: it.Ref,
		Raw:    string(it.Raw),
		SHA256: store.RecordSHA256(it.Raw),
	}
	if it.Mapped != nil {
		return normalizeMapped(r, it.Mapped)
	}
	r.Host = first(f, hostKeys)
	r.User = first(f, userKeys)
	r.Image = first(f, imageKeys)
	r.CommandLine = first(f, cmdKeys)
	r.ParentImage = first(f, pimageKeys)
	r.ParentCommandLine = first(f, pcmdKeys)
	r.FilePath = first(f, fileKeys)
	r.FileHash = first(f, hashKeys)
	r.SrcIP = first(f, srcIPKeys)
	r.SrcPort = first(f, srcPortKeys)
	r.DstIP = first(f, dstIPKeys)
	r.DstPort = first(f, dstPortKeys)
	r.DstHost = first(f, dstHostKeys)
	r.RegistryKey = first(f, regKeys)
	r.EventCode = first(f, codeKeys)
	r.Provider = first(f, providerKeys)
	r.OriginalID = first(f, origIDKeys)

	// Process identity. Windows Security 4688 names the new process
	// NewProcessId and its creator ProcessId; everywhere else ProcessId is
	// the process the event is about.
	if np := f["newprocessid"]; np != "" {
		r.PID = normPID(np)
		r.PPID = normPID(first(f, []string{"processid", "creatorprocessid"}))
	} else {
		r.PID = normPID(first(f, []string{"processid", "process.pid", "pid"}))
		r.PPID = normPID(first(f, []string{"parentprocessid", "process.parent.pid", "ppid", "parent_pid"}))
	}

	r.Category = strings.ToLower(first(f, categoryKeys))
	if r.Category == "" {
		r.Category = deriveCategory(r.Provider, r.EventCode)
	}
	r.TimeMS, r.EventTime, r.TimeConfidence = eventTime(f)
	return r
}

// normalizeMapped applies an adapter's explicit mapping and nothing else.
func normalizeMapped(r store.EvRecord, m map[string]string) store.EvRecord {
	g := func(k string) string { return strings.TrimSpace(m[k]) }
	r.Host, r.User, r.Image, r.CommandLine = g("host"), g("user"), g("image"), g("cmd")
	r.ParentImage, r.ParentCommandLine, r.FilePath, r.FileHash = g("pimage"), g("pcmd"), g("file"), g("hash")
	r.SrcIP, r.SrcPort, r.DstIP, r.DstPort, r.DstHost = g("src_ip"), g("src_port"), g("dst_ip"), g("dst_port"), g("dst_host")
	r.RegistryKey, r.EventCode, r.Provider, r.OriginalID = g("registry"), g("code"), g("provider"), g("orig_id")
	r.PID, r.PPID = normPID(g("pid")), normPID(g("ppid"))
	r.Category = strings.ToLower(g("category"))
	r.TimeConfidence = TimeAbsent
	if v := g("time"); v != "" {
		r.TimeConfidence = TimeUnparsed
		if t, conf, ok := parseTime(v); ok {
			r.TimeMS, r.EventTime, r.TimeConfidence = t.UnixMilli(), t.UTC().Format(time.RFC3339Nano), conf
		}
	}
	return r
}

// normPID writes a process id in decimal. Windows Security events print ids
// in hex ("0x1a2c"); Sysmon prints decimal. A value that is not a number is
// kept as written.
func normPID(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		if n, err := strconv.ParseUint(s[2:], 16, 64); err == nil {
			return strconv.FormatUint(n, 10)
		}
		return s
	}
	if n, err := strconv.ParseUint(s, 10, 64); err == nil {
		return strconv.FormatUint(n, 10)
	}
	return s
}

var sysmonCategories = map[string]string{
	"1": "process_creation", "2": "file_time_change", "3": "network_connection", "5": "process_terminated",
	"6": "driver_load", "7": "image_load", "8": "create_remote_thread", "9": "raw_access_read",
	"10": "process_access", "11": "file_create", "12": "registry_create_delete", "13": "registry_set",
	"14": "registry_rename", "15": "file_stream_create", "17": "pipe_created", "18": "pipe_connected",
	"22": "dns_query", "23": "file_delete", "25": "process_tampering", "26": "file_delete_detected",
}

var securityCategories = map[string]string{
	"4624": "logon", "4625": "logon_failed", "4634": "logoff", "4648": "explicit_credential_logon",
	"4672": "special_privileges_logon", "4688": "process_creation", "4689": "process_terminated",
	"4698": "scheduled_task_created", "4720": "account_created", "4722": "account_enabled",
	"4728": "group_member_added", "4732": "group_member_added", "4756": "group_member_added",
	"4768": "kerberos_tgt_request", "4769": "kerberos_service_ticket", "4776": "credential_validation",
	"1102": "audit_log_cleared",
}

// deriveCategory maps provider + event code to a category, for the providers
// whose codes are documented. Unknown providers get no category: event code 1
// means process creation in Sysmon and something else elsewhere.
func deriveCategory(provider, code string) string {
	p := strings.ToLower(provider)
	switch {
	case strings.Contains(p, "sysmon"):
		return sysmonCategories[code]
	case strings.Contains(p, "security-auditing"):
		return securityCategories[code]
	case strings.Contains(p, "service control manager") && code == "7045":
		return "service_installed"
	}
	return ""
}

// Timestamp confidence values.
const (
	TimeExplicit   = "explicit"    // the value carries a zone or is an epoch
	TimeSourceUTC  = "source_utc"  // the field is UTC by the source's definition (Sysmon UtcTime)
	TimeAssumedUTC = "assumed_utc" // no zone was given; read as UTC, which may be wrong
	TimeUnparsed   = "unparsed"    // a time field exists but could not be read
	TimeAbsent     = "absent"      // no time field
)

var zoned = []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02T15:04:05.999999999Z0700"}
var unzoned = []string{"2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999", "2006/01/02 15:04:05", "01/02/2006 15:04:05"}

// eventTime reads the event's time and says how sure the reading is.
func eventTime(f map[string]string) (int64, string, string) {
	sawField := false
	for _, k := range explicitTimes {
		v := strings.TrimSpace(f[k])
		if v == "" {
			continue
		}
		sawField = true
		if t, conf, ok := parseTime(v); ok {
			return t.UnixMilli(), t.UTC().Format(time.RFC3339Nano), conf
		}
	}
	if v := strings.TrimSpace(f["utctime"]); v != "" {
		sawField = true
		for _, l := range unzoned {
			if t, err := time.ParseInLocation(l, v, time.UTC); err == nil {
				return t.UnixMilli(), t.UTC().Format(time.RFC3339Nano), TimeSourceUTC
			}
		}
	}
	if sawField {
		return 0, "", TimeUnparsed
	}
	return 0, "", TimeAbsent
}

func parseTime(v string) (time.Time, string, bool) {
	// PowerShell's ConvertTo-Json writes /Date(1700000000000)/.
	if strings.HasPrefix(v, "/Date(") && strings.HasSuffix(v, ")/") {
		inner := strings.TrimSuffix(strings.TrimPrefix(v, "/Date("), ")/")
		if i := strings.IndexAny(inner, "+-"); i > 0 {
			inner = inner[:i]
		}
		if ms, err := strconv.ParseInt(inner, 10, 64); err == nil {
			return time.UnixMilli(ms), TimeExplicit, true
		}
	}
	if isDigits(v) {
		n, err := strconv.ParseInt(v, 10, 64)
		if err == nil {
			switch len(v) {
			case 10:
				return time.Unix(n, 0), TimeExplicit, true
			case 13:
				return time.UnixMilli(n), TimeExplicit, true
			case 16: // microseconds (journald __REALTIME_TIMESTAMP)
				return time.UnixMicro(n), TimeExplicit, true
			case 19: // nanoseconds
				return time.Unix(0, n), TimeExplicit, true
			}
		}
		return time.Time{}, "", false
	}
	// Epoch seconds with a fraction (Zeek ts, auditd msg=audit(…)).
	if sec, frac, ok := strings.Cut(v, "."); ok && len(sec) == 10 && isDigits(sec) && isDigits(frac) {
		s, _ := strconv.ParseInt(sec, 10, 64)
		ns, _ := strconv.ParseInt((frac + "000000000")[:9], 10, 64)
		return time.Unix(s, ns), TimeExplicit, true
	}
	for _, l := range zoned {
		if t, err := time.Parse(l, v); err == nil {
			return t, TimeExplicit, true
		}
	}
	for _, l := range unzoned {
		if t, err := time.ParseInLocation(l, v, time.UTC); err == nil {
			return t, TimeAssumedUTC, true
		}
	}
	return time.Time{}, "", false
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
