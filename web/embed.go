// Package web embeds the built UI (web/dist, produced by `npm run build`).
package web

import "embed"

// Dist holds dist/. A placeholder index.html is committed so the Go build
// works before the UI has been built.
//
//go:embed all:dist
var Dist embed.FS
