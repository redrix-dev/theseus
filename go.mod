module github.com/redrix-dev/theseus

go 1.26.3

require (
	github.com/Autumn-27/norma v0.4.10
	modernc.org/sqlite v1.62.0
)

require (
	github.com/creack/pty v1.1.24 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/hinshun/vt10x v0.0.0-20220301184237-5011da428d02 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/net v0.55.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)

// The ARTEX fork maintains norma as BaaRai/Norma; upstream Autumn-27/norma has
// no v0.4.10 tag. Same pin ARTEX builds against (see ARTEX's go.mod).
replace github.com/Autumn-27/norma => github.com/BaaRai/Norma v0.4.10
