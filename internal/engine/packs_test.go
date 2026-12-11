package engine

import (
	"github.com/redrix-dev/theseus/internal/pack"
	"github.com/redrix-dev/theseus/internal/pack/reveng"
)

// testPacks is the registry every engine test builds an engine with: the
// binary's real pack, plus the documents pack in the seam tests.
var testPacks = pack.MustRegistry(reveng.Pack)

// testPack is the resolved pack a hand-built run context carries, exactly as
// StartRun would have resolved it.
var testPack = reveng.Pack
