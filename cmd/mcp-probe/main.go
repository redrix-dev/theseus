// Command mcp-probe connects to an MCP server the way THESEUS does and
// prints what it finds: tool count, the read-only split, the schema size the
// model would pay for, and one real call. Use it to check a server before
// pointing agents at it.
//
//	go run ./cmd/mcp-probe -url http://127.0.0.1:8080/mcp
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/norma/tool"

	"github.com/redrix-dev/theseus/internal/mcpclient"
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
)

func main() {
	url := flag.String("url", "http://127.0.0.1:8080/mcp", "Streamable HTTP MCP endpoint")
	callName := flag.String("call", "get_program_info", "tool to call once (empty = none)")
	args := flag.String("args", "{}", "JSON arguments for -call")
	schemaOf := flag.String("schema", "", "print this tool's input schema")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c := mcpclient.New("ghidra", *url, nil)
	ts, err := c.ListTools(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "list tools:", err)
		os.Exit(1)
	}
	ro, chars := 0, 0
	type sized struct {
		name  string
		chars int
	}
	var all []sized
	for _, t := range ts {
		w := mcpclient.Wrap(c, t)
		b, _ := json.Marshal(w.InputSchema())
		n := len(w.Name()) + len(w.Description()) + len(b)
		chars += n
		all = append(all, sized{t.Name, n})
		if t.ReadOnly() {
			ro++
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].chars > all[j].chars })

	// The default allowlists must name tools this server really offers.
	have := map[string]bool{}
	for _, t := range ts {
		have[mcpclient.ToolName("ghidra", t.Name)] = true
		if t.Name == *schemaOf {
			b, _ := json.MarshalIndent(t.InputSchema, "", "  ")
			fmt.Printf("%s schema:\n%s\n", t.Name, b)
		}
	}
	defaults := pack.Expand(append(append([]string{}, reveng.Pack.Tools.Read...), reveng.Pack.Tools.Write...), []string{"ghidra"})
	var missing []string
	allowChars := 0
	for _, n := range defaults {
		if !have[n] {
			missing = append(missing, n)
		}
		for _, a := range all {
			if mcpclient.ToolName("ghidra", a.name) == n {
				allowChars += a.chars
			}
		}
	}
	fmt.Printf("Default allowlists: %d ghidra tools ≈ %d tokens; missing on this server: %v\n", len(defaults), allowChars/4, missing)
	fmt.Printf("%d tools (%d read-only). All schemas together: %d chars ≈ %d tokens per model call.\n", len(ts), ro, chars, chars/4)
	fmt.Print("Largest: ")
	for i := 0; i < 5 && i < len(all); i++ {
		fmt.Printf("%s (%d)  ", all[i].name, all[i].chars/4)
	}
	fmt.Println()

	if *callName == "" {
		return
	}
	for _, t := range ts {
		if t.Name != *callName {
			continue
		}
		res, err := mcpclient.Wrap(c, t).Call(ctx, json.RawMessage(*args), &tool.ToolContext{MaxOutputChars: 4000})
		if err != nil {
			fmt.Fprintln(os.Stderr, "call:", err)
			os.Exit(1)
		}
		var b strings.Builder
		for _, blk := range res.Content {
			b.WriteString(blk.Text)
		}
		fmt.Printf("\n%s(%s) error=%v:\n%s\n", *callName, *args, res.IsError, b.String())
		return
	}
	fmt.Fprintf(os.Stderr, "no tool named %q\n", *callName)
	os.Exit(1)
}
