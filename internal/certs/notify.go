package certs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"ceci/internal/audit"
	"ceci/internal/config"
	"ceci/internal/store"
)

const notifySettingKey = "notify_settings"

// NotifySettings control certificate expiry notifications. They are stored
// encrypted (webhook URLs often contain secrets) and editable in the UI.
type NotifySettings struct {
	ExpiryDays []int            `json:"expiry_days"`
	Webhooks   []config.Webhook `json:"webhooks"`
}

func (s *NotifySettings) Validate() error {
	days := []int{}
	seen := map[int]bool{}
	for _, d := range s.ExpiryDays {
		if d < 1 || d > 365 {
			return errf(400, "expiry days must be between 1 and 365")
		}
		if !seen[d] {
			seen[d] = true
			days = append(days, d)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(days)))
	s.ExpiryDays = days
	if s.Webhooks == nil {
		s.Webhooks = []config.Webhook{}
	}
	for i, w := range s.Webhooks {
		u, err := url.Parse(strings.TrimSpace(w.URL))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errf(400, "webhook %d: URL must be http(s)://…", i+1)
		}
		s.Webhooks[i].URL = u.String()
		switch w.Format {
		case "":
			s.Webhooks[i].Format = "json"
		case "json", "slack", "discord", "ntfy":
		default:
			return errf(400, "webhook %d: format must be json, slack, discord or ntfy", i+1)
		}
	}
	return nil
}

func (m *Manager) NotifySettings(ctx context.Context) NotifySettings {
	s := NotifySettings{ExpiryDays: m.cfg.Notify.CertExpiryDays, Webhooks: m.cfg.Notify.Webhooks}
	if v, err := store.GetSetting(ctx, m.st.R, notifySettingKey); err == nil {
		var ct, dek []byte
		if _, err := fmt.Sscanf(v, "%x:%x", &ct, &dek); err == nil {
			if pt, err := m.kr.Open(ct, dek, []byte(notifySettingKey)); err == nil {
				_ = json.Unmarshal(pt, &s)
			}
		}
	}
	_ = s.Validate()
	return s
}

func (m *Manager) SetNotifySettings(ctx context.Context, ev audit.Event, s NotifySettings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	ct, dek, err := m.kr.Seal(b, []byte(notifySettingKey))
	if err != nil {
		return err
	}
	hosts := []string{}
	for _, w := range s.Webhooks {
		if u, err := url.Parse(w.URL); err == nil {
			hosts = append(hosts, w.Format+":"+u.Host)
		}
	}
	return m.st.Tx(ctx, func(tx *store.Tx) error {
		if err := store.SetSetting(ctx, tx, notifySettingKey, fmt.Sprintf("%x:%x", ct, dek)); err != nil {
			return err
		}
		ev.Action, ev.Resource = "settings.notify", "settings/notify"
		ev.Detail = merge(ev.Detail, map[string]any{"expiry_days": s.ExpiryDays, "webhooks": hosts})
		return m.audit.LogTx(ctx, tx, ev)
	})
}

// Notice is one message about a certificate, or about the license
// (then Cert is empty and License is set).
type Notice struct {
	Event    string `json:"event"` // cert.expiring | cert.expired | test | license.warning | license.state
	Cert     string `json:"certificate,omitempty"`
	License  string `json:"license_id,omitempty"`
	Status   string `json:"status"`
	DaysLeft int    `json:"days_left"`
	NotAfter string `json:"not_after"`
	Text     string `json:"text"`
	URL      string `json:"url,omitempty"`
}

func (m *Manager) noticeFor(c *Cert) Notice {
	left := time.Until(time.UnixMilli(c.NotAfter))
	days := int(left / day)
	n := Notice{Event: "cert.expiring", Cert: c.Name, Status: c.Status, DaysLeft: days,
		NotAfter: time.UnixMilli(c.NotAfter).UTC().Format(time.RFC3339)}
	when := time.UnixMilli(c.NotAfter).UTC().Format("2006-01-02 15:04 UTC")
	switch {
	case left <= 0:
		n.Event = "cert.expired"
		n.Text = fmt.Sprintf("Certificate %s EXPIRED %s ago (%s).", c.Name, humanDays(-left), when)
	case days == 0:
		n.Text = fmt.Sprintf("Certificate %s expires in %s (%s).", c.Name, left.Round(time.Hour), when)
	default:
		n.Text = fmt.Sprintf("Certificate %s expires in %s (%s).", c.Name, humanDays(left), when)
	}
	if c.AutoRenew {
		n.Text += " Auto-renew is on, so check why it did not renew."
	}
	if m.cfg.PublicURL != "" {
		n.URL = strings.TrimRight(m.cfg.PublicURL, "/") + "/certificates/" + url.PathEscape(c.Name)
	}
	return n
}

func humanDays(d time.Duration) string {
	n := int(d / day)
	if n == 1 {
		return "1 day"
	}
	if n == 0 {
		return d.Round(time.Hour).String()
	}
	return fmt.Sprintf("%d days", n)
}

// send posts a notice to one webhook.
func (m *Manager) send(ctx context.Context, w config.Webhook, n Notice) error {
	var body []byte
	ctype := "application/json"
	text := n.Text
	if n.URL != "" {
		text += " " + n.URL
	}
	switch w.Format {
	case "slack":
		body, _ = json.Marshal(map[string]string{"text": text})
	case "discord":
		body, _ = json.Marshal(map[string]string{"content": text})
	case "ntfy":
		body, ctype = []byte(text), "text/plain"
	default:
		body, _ = json.Marshal(n)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("the webhook's address is not valid")
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", "ceci")
	if w.Format == "ntfy" {
		if n.License != "" {
			req.Header.Set("Title", "CECI license "+n.License)
		} else {
			req.Header.Set("Title", "CECI certificate "+n.Cert)
		}
		req.Header.Set("Tags", "warning")
		if n.DaysLeft <= 1 {
			req.Header.Set("Priority", "high")
		}
	}
	resp, err := m.http.Do(req)
	if err != nil {
		// url.Error quotes the address, which often holds the webhook's secret.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook answered %s", resp.Status)
	}
	return nil
}

func (m *Manager) sendAll(ctx context.Context, s NotifySettings, n Notice) error {
	var errs []error
	for _, w := range s.Webhooks {
		if err := m.send(ctx, w, n); err != nil {
			u, _ := url.Parse(w.URL)
			errs = append(errs, fmt.Errorf("%s: %w", u.Host, err))
		}
	}
	return errors.Join(errs...)
}

// Notify sends n to every configured webhook. Without webhooks it does nothing.
func (m *Manager) Notify(ctx context.Context, n Notice) error {
	s := m.NotifySettings(ctx)
	if len(s.Webhooks) == 0 {
		return nil
	}
	return m.sendAll(ctx, s, n)
}

// TestNotify sends a test message to every configured webhook.
func (m *Manager) TestNotify(ctx context.Context, ev audit.Event) error {
	s := m.NotifySettings(ctx)
	if len(s.Webhooks) == 0 {
		return errf(400, "add a webhook first")
	}
	err := m.sendAll(ctx, s, Notice{Event: "test", Cert: "test", Status: "ok",
		Text: "CECI test notification: certificate expiry alerts will arrive here."})
	ev.Action, ev.Resource = "settings.notify_test", "settings/notify"
	if err != nil {
		ev.Outcome, ev.Reason = audit.OutcomeError, err.Error()
	}
	m.audit.Log(ctx, ev)
	if err != nil {
		return errf(502, "%v", err)
	}
	return nil
}

// CheckExpiry sends one notice per certificate when it crosses a threshold
// (e.g. 30, 7 and 1 days before expiry, and once when expired).
func (m *Manager) CheckExpiry(ctx context.Context) {
	s := m.NotifySettings(ctx)
	if len(s.Webhooks) == 0 {
		return
	}
	certs, err := m.List(ctx, ListFilter{})
	if err != nil {
		return
	}
	for _, c := range certs {
		// Short-lived certificates (hours) are renewed by their holder long
		// before any day-based threshold; a notice per renewal would be noise.
		if c.RevokedAt != nil || c.Info.ShortLived {
			continue
		}
		left := time.Until(time.UnixMilli(c.NotAfter))
		var crossed []int
		if left <= 0 {
			crossed = append(crossed, 0)
		}
		for _, d := range s.ExpiryDays {
			if left <= time.Duration(d)*day {
				crossed = append(crossed, d)
			}
		}
		if len(crossed) == 0 {
			continue
		}
		// Skip certificates expired for more than 30 days: someone already knows.
		if left < -30*day {
			continue
		}
		fresh := false
		for _, t := range crossed {
			var x int
			if err := m.st.R.QueryRowContext(ctx, "SELECT 1 FROM cert_notices WHERE cert_id = ? AND serial = ? AND threshold = ?",
				c.ID, c.Serial, t).Scan(&x); err != nil {
				fresh = true
			}
		}
		if !fresh {
			continue
		}
		n := m.noticeFor(c)
		sendErr := m.sendAll(ctx, s, n)
		ev := audit.Event{Action: "cert.notify", Resource: c.Resource(), ActorName: "system", ActorKind: "system",
			Detail: map[string]any{"event": n.Event, "days_left": n.DaysLeft, "serial": c.Serial}}
		if sendErr != nil {
			ev.Outcome, ev.Reason = audit.OutcomeError, sendErr.Error()
			m.log.Warn("expiry notification failed", "cert", c.Name, "err", sendErr)
		}
		_ = m.st.Tx(ctx, func(tx *store.Tx) error {
			if sendErr == nil {
				for _, t := range crossed {
					if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO cert_notices(cert_id, serial, threshold, sent_at) VALUES(?,?,?,?)",
						c.ID, c.Serial, t, store.Now()); err != nil {
						return err
					}
				}
			}
			return m.audit.LogTx(ctx, tx, ev)
		})
	}
}
