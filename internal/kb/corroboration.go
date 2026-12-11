package kb

import (
	"strconv"
	"strings"

	"github.com/redrix-dev/theseus/internal/store"
)

// Corroboration is a vector, never a total: how many independent evidence
// chains a claim set represents along each relation. A shared value on one
// dimension does not collapse the others — two mechanisms reading one source
// corroborate the mechanism, not the sampling.
type Corroboration struct {
	Source      int `json:"source"`
	Mechanism   int `json:"mechanism"`
	Acquisition int `json:"acquisition"`
	// Unresolved names the dimensions where the record cannot establish
	// independence: a cited claim (or an ancestor it inherits from) lacks the
	// identifier, or a derivation is missing. The count beside it is what the
	// record does support, not a claim about the world.
	Unresolved []string `json:"unresolved,omitempty"`
}

// Corroborate computes the independence vector over a claim set, one relation
// at a time. Each cited claim inherits the identifiers of the claims it derives
// from; a derived claim that has no acquisition of its own is a restatement and
// contributes no new chain. Claims are connected when they share an identifier;
// the count is the number of connected components, not the number of distinct
// labels.
func Corroborate(db *store.DB, projectID string, cited []store.Claim) (Corroboration, error) {
	claims := []store.Claim{}
	seen := map[int64]bool{}
	for _, c := range cited {
		if c.ID == 0 || seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		claims = append(claims, c)
	}
	if len(claims) == 0 {
		return Corroboration{}, nil
	}

	cache := map[int64]store.Claim{}
	for _, c := range claims {
		cache[c.ID] = c
	}
	load := func(id int64) (store.Claim, bool) {
		if c, ok := cache[id]; ok {
			return c, true
		}
		c, err := db.Claim(projectID, id)
		if err != nil {
			return store.Claim{}, false
		}
		cache[id] = c
		return c, true
	}

	type identifiers struct {
		source      map[string]bool
		mechanism   map[string]bool
		acquisition map[int64]bool
		broken      bool
	}
	ids := make([]identifiers, len(claims))
	var walk func(c store.Claim, stack map[int64]bool, out *identifiers)
	walk = func(c store.Claim, stack map[int64]bool, out *identifiers) {
		if stack[c.ID] {
			out.broken = true
			return
		}
		stack[c.ID] = true
		// A claim contributes its own acquisition only when it has one. A
		// restatement inherits the observation's identifiers and adds nothing.
		own := c.ReceiptID != 0 || strings.TrimSpace(c.Qualifier.SourceRef) != "" || len(c.DerivedFrom) == 0
		if own {
			if s := strings.ToLower(strings.TrimSpace(c.Qualifier.SourceRef)); s != "" {
				out.source[s] = true
			}
			if s := strings.ToLower(strings.TrimSpace(c.Source)); s != "" {
				out.mechanism[s] = true
			}
		}
		if c.ReceiptID != 0 {
			out.acquisition[c.ReceiptID] = true
		}
		for _, id := range c.DerivedFrom {
			prev, ok := load(id)
			if !ok {
				out.broken = true
				continue
			}
			walk(prev, stack, out)
		}
	}
	for i, c := range claims {
		ids[i] = identifiers{source: map[string]bool{}, mechanism: map[string]bool{}, acquisition: map[int64]bool{}}
		walk(c, map[int64]bool{}, &ids[i])
	}

	// Union-find per dimension over the cited claims.
	union := func(valueClaims map[string][]int) *uf {
		u := newUF(len(claims))
		for _, idxs := range valueClaims {
			for i := 1; i < len(idxs); i++ {
				u.union(idxs[0], idxs[i])
			}
		}
		return u
	}
	index := func(get func(identifiers) map[string]bool) map[string][]int {
		m := map[string][]int{}
		for i := range ids {
			for v := range get(ids[i]) {
				m[v] = append(m[v], i)
			}
		}
		return m
	}
	srcClaims := index(func(i identifiers) map[string]bool { return i.source })
	mechClaims := index(func(i identifiers) map[string]bool { return i.mechanism })
	acqClaims := map[string][]int{}
	for i := range ids {
		for id := range ids[i].acquisition {
			key := strconv.FormatInt(id, 10)
			acqClaims[key] = append(acqClaims[key], i)
		}
	}
	srcUF, mechUF, acqUF := union(srcClaims), union(mechClaims), union(acqClaims)

	count := func(u *uf, has func(int) bool) int {
		roots := map[int]bool{}
		for i := 0; i < len(claims); i++ {
			if has(i) {
				roots[u.find(i)] = true
			}
		}
		return len(roots)
	}
	out := Corroboration{
		Source:      count(srcUF, func(i int) bool { return len(ids[i].source) > 0 && !ids[i].broken }),
		Mechanism:   count(mechUF, func(i int) bool { return len(ids[i].mechanism) > 0 && !ids[i].broken }),
		Acquisition: count(acqUF, func(i int) bool { return len(ids[i].acquisition) > 0 && !ids[i].broken }),
	}
	for _, dim := range []string{"source", "mechanism", "acquisition"} {
		for i := range ids {
			missing := false
			switch dim {
			case "source":
				missing = len(ids[i].source) == 0
			case "mechanism":
				missing = len(ids[i].mechanism) == 0
			case "acquisition":
				missing = len(ids[i].acquisition) == 0
			}
			if missing || ids[i].broken {
				out.Unresolved = append(out.Unresolved, dim)
				break
			}
		}
	}
	return out, nil
}

type uf struct{ parent []int }

func newUF(n int) *uf {
	u := &uf{parent: make([]int, n)}
	for i := range u.parent {
		u.parent[i] = i
	}
	return u
}

func (u *uf) find(x int) int {
	for u.parent[x] != x {
		u.parent[x] = u.parent[u.parent[x]]
		x = u.parent[x]
	}
	return x
}

func (u *uf) union(a, b int) {
	ra, rb := u.find(a), u.find(b)
	if ra != rb {
		u.parent[rb] = ra
	}
}
