package eval

import (
	"net"
	"sort"
	"strings"

	"github.com/redrix-dev/theseus/internal/store"
)

// The rules-only baseline: fixed heuristics over normalized records, the kind
// a SIEM correlation rule set would hold. No model, no per-scenario tuning.
// It exists to be compared against, and to show what a model-driven
// investigation would have to beat.

// Finding is a baseline (or model) finding: a named conclusion and the
// evidence ids it rests on.
type Finding struct {
	Rule     string   `json:"rule"`
	Evidence []string `json:"evidence"`
	Hosts    []string `json:"hosts"`
}

var (
	officeApps   = []string{`\winword.exe`, `\excel.exe`, `\powerpnt.exe`, `\outlook.exe`, `\msaccess.exe`}
	scriptHosts  = []string{`\cmd.exe`, `\powershell.exe`, `\pwsh.exe`, `\wscript.exe`, `\cscript.exe`, `\mshta.exe`, `\rundll32.exe`, `\regsvr32.exe`}
	userWritable = []string{`\appdata\`, `\temp\`, `\programdata\`, `\users\public\`, `\downloads\`, "/tmp/", "/dev/shm/", "/var/tmp/"}
)

func hasAny(s string, subs []string) bool {
	s = strings.ToLower(s)
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func endsAny(s string, sufs []string) bool {
	s = strings.ToLower(s)
	for _, x := range sufs {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

func external(ip string) bool {
	p := net.ParseIP(ip)
	return p != nil && !p.IsPrivate() && !p.IsLoopback() && !p.IsLinkLocalUnicast() && !p.IsUnspecified()
}

// Baseline runs every rule over the records and returns its findings in a
// stable order. Each finding is emitted once per rule and evidence set.
func Baseline(recs []store.EvRecord) []Finding {
	var out []Finding
	seen := map[string]bool{}
	add := func(rule string, rs ...store.EvRecord) {
		f := Finding{Rule: rule}
		for _, r := range rs {
			f.Evidence = append(f.Evidence, r.EvidenceID)
			if r.Host != "" && !containsFold(f.Hosts, r.Host) {
				f.Hosts = append(f.Hosts, r.Host)
			}
		}
		sort.Strings(f.Evidence)
		k := rule + "|" + strings.Join(f.Evidence, ",")
		if !seen[k] {
			seen[k] = true
			out = append(out, f)
		}
	}
	type key struct{ host, pid string }
	flagged := map[key]bool{}
	procs := map[key][]store.EvRecord{}
	for _, r := range recs {
		if r.Category == "process_creation" && r.PID != "" {
			procs[key{strings.ToLower(r.Host), r.PID}] = append(procs[key{strings.ToLower(r.Host), r.PID}], r)
		}
	}
	for _, r := range recs {
		low := strings.ToLower(r.CommandLine)
		switch r.Category {
		case "process_creation":
			k := key{strings.ToLower(r.Host), r.PID}
			if endsAny(r.ParentImage, officeApps) && endsAny(r.Image, scriptHosts) {
				add("office_spawns_script_host", r)
				flagged[k] = true
			}
			if strings.Contains(low, " -enc ") || strings.Contains(low, " -encodedcommand ") || strings.Contains(low, " -e ") {
				add("encoded_powershell", r)
				flagged[k] = true
			}
			if hasAny(r.Image, userWritable) || (endsAny(r.Image, []string{`\rundll32.exe`, `\regsvr32.exe`}) && hasAny(r.CommandLine, userWritable)) {
				add("execution_from_user_writable_path", r)
				flagged[k] = true
			}
		case "registry_set":
			if strings.Contains(strings.ToLower(r.RegistryKey), `\currentversion\run`) {
				add("run_key_persistence", r)
			}
		case "file_create":
			if strings.Contains(strings.ToLower(r.FilePath), `\start menu\programs\startup\`) {
				add("startup_folder_persistence", r)
			}
		case "scheduled_task_created":
			if hasAny(r.Raw, userWritable) {
				add("scheduled_task_from_user_writable_path", r)
			}
		case "service_installed":
			if hasAny(r.Image, userWritable) || strings.Contains(strings.ToLower(r.Image), `\windows\temp\`) {
				add("service_from_user_writable_path", r)
			}
		case "audit_log_cleared":
			add("audit_log_cleared", r)
		}
	}
	// Outbound connections from a process another rule flagged.
	for _, r := range recs {
		if r.Category == "network_connection" && flagged[key{strings.ToLower(r.Host), r.PID}] {
			add("outbound_from_flagged_process", r)
		}
	}
	// Remote service creation: a network logon from another host shortly
	// before a service install on the same host.
	for _, s := range recs {
		if s.Category != "service_installed" || s.TimeMS == 0 {
			continue
		}
		for _, l := range recs {
			if l.Category == "logon" && strings.EqualFold(l.Host, s.Host) && l.SrcIP != "" && l.TimeMS <= s.TimeMS && s.TimeMS-l.TimeMS <= 10*60_000 && l.TimeMS > 0 {
				add("network_logon_then_service_install", l, s)
			}
		}
	}
	// Repeated failures followed by success from the same source.
	type src struct{ host, ip string }
	fails := map[src][]store.EvRecord{}
	for _, r := range recs {
		if r.Category == "logon_failed" && r.SrcIP != "" {
			k := src{strings.ToLower(r.Host), r.SrcIP}
			fails[k] = append(fails[k], r)
		}
	}
	for _, r := range recs {
		if r.Category != "logon" || r.SrcIP == "" {
			continue
		}
		if fs := fails[src{strings.ToLower(r.Host), r.SrcIP}]; len(fs) >= 5 {
			var before []store.EvRecord
			for _, f := range fs {
				if f.TimeMS > 0 && f.TimeMS <= r.TimeMS && r.TimeMS-f.TimeMS <= 30*60_000 {
					before = append(before, f)
				}
			}
			if len(before) >= 5 {
				add("failed_logons_then_success", append(before, r)...)
			}
		}
		if external(r.SrcIP) {
			add("logon_from_external_address", r)
		}
	}
	// Sources that disagree about one process's parent.
	for _, ps := range procs {
		for i := 0; i < len(ps); i++ {
			for j := i + 1; j < len(ps); j++ {
				a, b := ps[i], ps[j]
				dt := a.TimeMS - b.TimeMS
				if dt < 0 {
					dt = -dt
				}
				if a.PPID != "" && b.PPID != "" && a.PPID != b.PPID && dt <= 2000 {
					add("conflicting_process_ancestry", a, b)
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Rule != out[j].Rule {
			return out[i].Rule < out[j].Rule
		}
		return strings.Join(out[i].Evidence, ",") < strings.Join(out[j].Evidence, ",")
	})
	return out
}

func containsFold(xs []string, s string) bool {
	for _, x := range xs {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
