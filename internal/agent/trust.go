package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ceci/internal/pki"
)

// errNoTrustAccess means the service may not read the trust stream.
var errNoTrustAccess = errors.New(`the trust stream needs read on "trust" for this service (e.g. a viewer binding on "trust"); polling only`)

// followTrust follows /v1/trust/events until ctx ends, reconnecting with
// Last-Event-ID after the server closes a stream or the network drops it.
// Without access it logs once and stops: polling still works.
func (a *Agent) followTrust(ctx context.Context) {
	var last int64 = -1 // -1: not known yet (first connection)
	backoff := 5 * time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := a.streamOnce(ctx, &last)
		if errors.Is(err, errNoTrustAccess) {
			a.log.Warn(err.Error())
			return
		}
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = 5 * time.Second // the stream worked for a while
		}
		if err != nil {
			a.log.Warn("trust stream interrupted", "err", err, "retry_in", backoff)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 5*time.Minute)
	}
}

// streamClient is the identity client without an overall timeout (the
// stream lasts up to 15 minutes); a read deadline per line guards it.
func (a *Agent) streamClient() (*http.Client, error) {
	hc, err := a.client()
	if err != nil {
		return nil, err
	}
	hc.Timeout = 0
	return hc, nil
}

func (a *Agent) streamOnce(ctx context.Context, last *int64) error {
	hc, err := a.streamClient()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(a.cfg.Server, "/")+"/v1/trust/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("User-Agent", "ceci-agent")
	if *last >= 0 {
		req.Header.Set("Last-Event-ID", strconv.FormatInt(*last, 10))
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusForbidden:
		return errNoTrustAccess
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("trust stream: %s", resp.Status)
	}
	// The server pings every 25 s: two minutes of silence means a dead link.
	idle := time.AfterFunc(2*time.Minute, cancel)
	defer idle.Stop()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	var id, event, data string
	for sc.Scan() {
		idle.Reset(2 * time.Minute)
		line := sc.Text()
		switch {
		case line == "":
			if event != "" {
				a.dispatch(event, []byte(data), id, last)
			}
			id, event, data = "", "", ""
		case strings.HasPrefix(line, "id: "):
			id = line[4:]
		case strings.HasPrefix(line, "event: "):
			event = line[7:]
		case strings.HasPrefix(line, "data: "):
			data = line[6:]
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return errors.New("trust stream closed")
}

// dispatch records the event id and wakes the main loop when the event
// concerns this host.
func (a *Agent) dispatch(event string, data []byte, id string, last *int64) {
	switch event {
	case "ready": // the newest event now; where a first connection starts
		var r struct {
			Seq int64 `json:"seq"`
		}
		if json.Unmarshal(data, &r) == nil {
			a.readySeq = r.Seq
			if *last < 0 {
				*last = r.Seq
			}
		}
		return
	case "reload": // missed events: start again from the newest
		*last = a.readySeq
	}
	if n, err := strconv.ParseInt(id, 10, 64); err == nil && n > *last {
		*last = n
	}
	if w := a.onTrustEvent(event, data); w != wakeNone {
		select {
		case a.wake <- w:
		default: // a wake is already pending
		}
	}
}

// onTrustEvent decides what an event means for this host:
//   - ca.rotated (mTLS): renew the identity under the new intermediate now
//   - cert.revoked naming the identity: it cannot be renewed; say so
//   - cert.revoked naming a synced certificate's local serial: sync now
//   - reload (missed events): check now
//
// Anything else, including events about other certificates, is ignored.
func (a *Agent) onTrustEvent(event string, data []byte) wake {
	var d struct {
		Serial  string `json:"serial"`
		Purpose string `json:"purpose"`
	}
	_ = json.Unmarshal(data, &d)
	switch event {
	case "reload":
		return wakeSync
	case "ca.rotated":
		if d.Purpose == "" || d.Purpose == "mtls" {
			return wakeRenewIdentity
		}
	case "cert.revoked":
		if d.Serial == "" {
			return wakeNone
		}
		if cur, err := readLeaf(a.cfg.Identity); err == nil && strings.EqualFold(pki.SerialHex(cur.SerialNumber), d.Serial) {
			a.log.Error("this host's identity certificate was revoked: enroll it again (ceci enroll)", "serial", d.Serial)
			return wakeNone
		}
		for _, s := range a.cfg.Certs {
			if local, err := readLeaf(s.Dir); err == nil && strings.EqualFold(pki.SerialHex(local.SerialNumber), d.Serial) {
				return wakeSync
			}
		}
	}
	return wakeNone
}
