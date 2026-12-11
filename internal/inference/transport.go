package inference

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

// DeniedError is a request refused before it was sent. It is a distinct type
// so callers can tell a policy denial from a provider failure.
type DeniedError struct{ Reason string }

func (e *DeniedError) Error() string { return "inference blocked by policy: " + e.Reason }

// IsDenied reports whether err is (or wraps) a policy denial.
func IsDenied(err error) bool {
	var d *DeniedError
	return errors.As(err, &d)
}

// Outcome is what happened to one HTTP attempt.
type Outcome string

const (
	OutcomeTransmitted     Outcome = "transmitted"      // sent; the provider answered 2xx
	OutcomeProviderFailure Outcome = "provider_failure" // sent (or sending began); the provider or network failed
	OutcomeDenied          Outcome = "denied"           // refused here; nothing was sent
)

// Attempt is one HTTP attempt as the activity log records it: metadata only,
// never a body or a header.
type Attempt struct {
	Destination string // scheme://host
	Result      Result
	Outcome     Outcome
	Detail      string // denial reason or failure summary
}

// Guard is an http.RoundTripper that asks Check before every attempt —
// first tries, retries, compaction calls, anything that uses this client —
// and sends nothing when the answer is no. Check reads the current project,
// profile and grant, so a revocation applies to the very next attempt,
// including work already queued.
type Guard struct {
	Base   http.RoundTripper
	Check  func(*http.Request) Result
	Record func(Attempt) // optional
}

// RoundTrip implements http.RoundTripper.
func (g *Guard) RoundTrip(req *http.Request) (*http.Response, error) {
	res := g.Check(req)
	at := Attempt{Destination: origin(req.URL), Result: res}
	if !res.Allowed {
		at.Outcome, at.Detail = OutcomeDenied, res.Reason
		g.record(at)
		return nil, &DeniedError{Reason: res.Reason}
	}
	ctx := req.Context()
	if res.RequireLoopback {
		ctx = context.WithValue(ctx, loopbackKey{}, true)
	}
	resp, err := g.Base.RoundTrip(req.WithContext(ctx))
	switch {
	case err != nil:
		at.Outcome, at.Detail = OutcomeProviderFailure, err.Error()
	case resp.StatusCode >= 300:
		at.Outcome, at.Detail = OutcomeProviderFailure, resp.Status
	default:
		at.Outcome = OutcomeTransmitted
	}
	g.record(at)
	return resp, err
}

func (g *Guard) record(a Attempt) {
	if g.Record != nil {
		g.Record(a)
	}
}

type loopbackKey struct{}

// Transport is the base transport for inference: no proxy from the
// environment (a proxy would carry the request through a third host the
// policy never saw), and a dialer that refuses a non-loopback peer when the
// request's authorization requires one.
func Transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	// A pooled connection could carry a loopback-required request over a
	// socket dialed for another one; there is one destination per provider,
	// but keep the invariant local to each request anyway.
	t.DisableKeepAlives = true
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if ctx.Value(loopbackKey{}) != nil {
			if err := RequireLoopbackPeer(c.RemoteAddr()); err != nil {
				c.Close()
				return nil, &DeniedError{Reason: err.Error()}
			}
		}
		return c, nil
	}
	return t
}

// RequireLoopbackPeer checks the address a connection actually reached. This
// is the technical half of "local device": the declaration says local, the
// socket shows where it went.
func RequireLoopbackPeer(a net.Addr) error {
	tcp, ok := a.(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		return fmt.Errorf("a local-device profile connected to %s, which is not a loopback address", a)
	}
	return nil
}

// Client wraps a guard in a client that never follows a redirect: a 3xx is
// returned to the provider as an error response, so a redirect cannot move
// the request to a host the policy did not evaluate.
func Client(g *Guard) *http.Client {
	return &http.Client{
		Transport: g,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return fmt.Errorf("redirect to %s refused: inference requests never follow redirects", origin(req.URL))
		},
	}
}
