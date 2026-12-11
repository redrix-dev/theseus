package telemetry

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// MaxRecordBytes bounds one original record. A larger item is rejected with a
// reason rather than truncated: a truncated record is not the original.
const MaxRecordBytes = 64 << 10

// ---- JSON Lines ----

type jsonlImporter struct{}

func (jsonlImporter) Descriptor() Descriptor {
	return fileDescriptor("jsonl", "JSON Lines export (one event object per line: Sysmon/ECS/Winlogbeat-style or generic)",
		"exercised by tests and the synthetic scenarios; real Winlogbeat/Elastic exports not yet exercised")
}

func (jsonlImporter) Parse(data []byte, emit func(RawItem)) error {
	line := 0
	for len(data) > 0 {
		line++
		i := bytes.IndexByte(data, '\n')
		var raw []byte
		if i < 0 {
			raw, data = data, nil
		} else {
			raw, data = data[:i], data[i+1:]
		}
		raw = bytes.TrimRight(raw, "\r")
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		ref := fmt.Sprintf("line %d", line)
		emit(objectItem(ref, raw))
	}
	return nil
}

// objectItem reads one JSON object's fields, keeping raw exactly as given.
func objectItem(ref string, raw []byte) RawItem {
	it := RawItem{Ref: ref, Raw: append([]byte(nil), raw...)}
	if len(raw) > MaxRecordBytes {
		it.Err = fmt.Errorf("record is %d bytes, over the %d-byte limit", len(raw), MaxRecordBytes)
		return it
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		it.Err = fmt.Errorf("invalid JSON: %v", err)
		return it
	}
	if dec.More() {
		it.Err = errors.New("more than one JSON value on the line")
		return it
	}
	obj, ok := v.(map[string]any)
	if !ok {
		it.Err = errors.New("not a JSON object")
		return it
	}
	it.Fields = map[string]string{}
	flatten("", obj, it.Fields)
	return it
}

func flatten(prefix string, v any, out map[string]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			key := strings.ToLower(k)
			if prefix != "" {
				key = prefix + "." + key
			}
			flatten(key, val, out)
		}
	case []any:
		// Arrays are kept as their JSON text under the key; elements are not
		// guessed into fields.
		b, _ := json.Marshal(x)
		if prefix != "" {
			out[prefix] = string(b)
		}
	case nil:
	case json.Number:
		out[prefix] = x.String()
	case string:
		out[prefix] = x
	default:
		out[prefix] = fmt.Sprint(x)
	}
}

// ---- JSON array (Get-WinEvent | ConvertTo-Json, SIEM exports) ----

type jsonArrayImporter struct{}

func (jsonArrayImporter) Descriptor() Descriptor {
	return fileDescriptor("json", "JSON array of event objects",
		"exercised by tests; Get-WinEvent | ConvertTo-Json output is read but its Message text is not parsed into fields")
}

func (jsonArrayImporter) Parse(data []byte, emit func(RawItem)) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("not a JSON array: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return errors.New("not a JSON array: the file must start with [")
	}
	n := 0
	for dec.More() {
		n++
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("element %d: %w", n, err)
		}
		emit(objectItem(fmt.Sprintf("element %d", n), raw))
	}
	return nil
}

// ---- CSV ----

type csvImporter struct{}

func (csvImporter) Descriptor() Descriptor {
	return fileDescriptor("csv", "CSV with a header row (column names map to fields as in JSON)",
		"exercised by tests; real SIEM CSV exports not yet exercised")
}

func (csvImporter) Parse(data []byte, emit func(RawItem)) error {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.LazyQuotes = false
	header, err := r.Read()
	if err != nil {
		return fmt.Errorf("no header row: %w", err)
	}
	for i := range header {
		header[i] = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(header[i], string(rune(0xFEFF))))) // a UTF-8 byte order mark
	}
	start := r.InputOffset()
	row := 1
	for {
		fields, err := r.Read()
		end := r.InputOffset()
		if errors.Is(err, io.EOF) {
			return nil
		}
		row++
		raw := bytes.TrimRight(data[start:end], "\r\n")
		start = end
		it := RawItem{Ref: fmt.Sprintf("row %d", row), Raw: append([]byte(nil), raw...)}
		switch {
		case err != nil:
			it.Err = fmt.Errorf("invalid CSV: %v", err)
		case len(raw) > MaxRecordBytes:
			it.Err = fmt.Errorf("record is %d bytes, over the %d-byte limit", len(raw), MaxRecordBytes)
		case len(fields) != len(header):
			it.Err = fmt.Errorf("%d fields, header has %d", len(fields), len(header))
		default:
			it.Fields = map[string]string{}
			for i, h := range header {
				if v := fields[i]; v != "" {
					it.Fields[h] = v
				}
			}
		}
		emit(it)
	}
}

// ---- Windows event XML (wevtutil qe <log|file.evtx> /f:xml) ----

type xmlImporter struct{}

func (xmlImporter) Descriptor() Descriptor {
	return fileDescriptor("xml", "Windows event XML, as written by wevtutil qe /f:xml (live log or an exported .evtx with /lf:true)",
		"exercised by tests on hand-written Sysmon and Security events in wevtutil's schema; output from a real wevtutil run not yet exercised. Binary .evtx is not parsed: export it to XML first")
}

func (xmlImporter) Parse(data []byte, emit func(RawItem)) error {
	dec := xml.NewDecoder(bytes.NewReader(data))
	n := 0
	for {
		start := dec.InputOffset()
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("invalid XML after event %d: %w", n, err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Event" {
			continue
		}
		n++
		fields := map[string]string{}
		if err := readEvent(dec, se, fields); err != nil {
			return fmt.Errorf("event %d: %w", n, err)
		}
		end := dec.InputOffset()
		raw := bytes.TrimSpace(data[start:end])
		it := RawItem{Ref: fmt.Sprintf("event %d", n), Raw: append([]byte(nil), raw...), Fields: fields}
		if len(raw) > MaxRecordBytes {
			it.Fields, it.Err = nil, fmt.Errorf("record is %d bytes, over the %d-byte limit", len(raw), MaxRecordBytes)
		}
		emit(it)
	}
}

// readEvent flattens one <Event> into fields. System elements become
// "system.<name>" (attributes "system.<name>.<attr>"); EventData <Data
// Name="X"> becomes "x"; anything else is flattened by path.
func readEvent(dec *xml.Decoder, root xml.StartElement, out map[string]string) error {
	var path []string
	var dataName string
	var text strings.Builder
	key := func() string { return strings.ToLower(strings.Join(path, ".")) }
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			text.Reset()
			dataName = ""
			for _, a := range t.Attr {
				if t.Name.Local == "Data" && a.Name.Local == "Name" {
					dataName = strings.ToLower(a.Value)
					continue
				}
				out[key()+"."+strings.ToLower(a.Name.Local)] = a.Value
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			if t.Name.Local == root.Name.Local && len(path) == 0 {
				return nil
			}
			v := strings.TrimSpace(text.String())
			if v != "" {
				k := key()
				if t.Name.Local == "Data" && dataName != "" {
					k = dataName
				}
				out[k] = v
			}
			text.Reset()
			dataName = ""
			if len(path) > 0 {
				path = path[:len(path)-1]
			}
		}
	}
}
