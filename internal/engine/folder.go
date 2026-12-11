package engine

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// confined wraps a file tool so every path it is given must resolve inside
// root. norma's Read/LS/Grep/Glob accept any path; this keeps agents in the
// project folder.
type confined struct {
	tool.CoreTool
	root     string
	writable bool
}

var pathKeys = []string{"file_path", "path", "dir", "directory"}

func (c confined) CheckPermissions(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
	var args map[string]any
	_ = json.Unmarshal(in, &args)
	for _, k := range pathKeys {
		p, ok := args[k].(string)
		if !ok || p == "" {
			continue
		}
		if !inside(c.root, p) {
			return permission.Denied("path " + p + " is outside the project folder " + c.root)
		}
	}
	if !c.writable && !c.IsReadOnly(in) {
		return permission.Denied("the project folder is read-only")
	}
	return permission.Allowed()
}

func inside(root, p string) bool {
	if !filepath.IsAbs(p) {
		p = filepath.Join(root, p)
	}
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(p))
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel))
}

// folderTools returns the file tools offered for the project folder.
func folderTools(root string, writable bool) []tool.CoreTool {
	ts := []tool.CoreTool{tool.NewLS(), tool.NewRead(), tool.NewGrep(), tool.NewGlob()}
	if writable {
		ts = append(ts, tool.NewWrite(), tool.NewEdit())
	}
	out := make([]tool.CoreTool, len(ts))
	for i, t := range ts {
		out[i] = confined{CoreTool: t, root: root, writable: writable}
	}
	return out
}
