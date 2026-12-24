// Package app wires config, storage, crypto and audit together and handles first-run bootstrap.
package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/certs"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/license"
	"ceci/internal/rekey"
	"ceci/internal/store"
	"ceci/internal/trust"
)

type App struct {
	Config  *config.Config
	Store   *store.Store
	Keyring *crypto.Keyring
	Audit   *audit.Logger
	Log     *slog.Logger
	closers []io.Closer
}

func NewLogger(level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: l}))
}

// Open loads the master key, opens the database and the audit logger.
func Open(ctx context.Context, cfg *config.Config, log *slog.Logger) (*App, error) {
	kr, err := crypto.LoadKEK(cfg.MasterKey)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	return open(ctx, cfg, log, st, kr)
}

// OpenExclusive is Open for an offline job on an existing database that no
// other process may have open (store.OpenExclusive). The app gets the first
// of krs that is the database's master key.
func OpenExclusive(ctx context.Context, cfg *config.Config, log *slog.Logger, krs ...*crypto.Keyring) (*App, error) {
	st, err := store.OpenExclusive(ctx, cfg.DBPath())
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	return open(ctx, cfg, log, st, krs...)
}

func open(ctx context.Context, cfg *config.Config, log *slog.Logger, st *store.Store, krs ...*crypto.Keyring) (*App, error) {
	a := &App{Config: cfg, Store: st, Log: log}
	var err error
	for _, kr := range krs {
		a.Keyring = kr
		if err = a.checkKey(ctx); err == nil {
			break
		}
	}
	if err != nil {
		st.Close()
		return nil, err
	}
	var stream io.Writer
	switch {
	case cfg.Audit.Stream == "stdout":
		stream = os.Stdout
	case strings.HasPrefix(cfg.Audit.Stream, "file:"):
		f, err := os.OpenFile(strings.TrimPrefix(cfg.Audit.Stream, "file:"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			st.Close()
			return nil, fmt.Errorf("audit stream: %w", err)
		}
		stream = f
		a.closers = append(a.closers, f)
	}
	if a.Audit, err = audit.New(ctx, st, cfg.Audit, stream, log); err != nil {
		st.Close()
		return nil, err
	}
	return a, nil
}

// checkKey makes sure the master key matches the one this database was created with.
func (a *App) checkKey(ctx context.Context) error {
	const k = "master_key_check"
	v, err := store.GetSetting(ctx, a.Store.R, k)
	if err == store.ErrNotFound {
		ct, dek, err := a.Keyring.Seal([]byte("ceci"), []byte(k))
		if err != nil {
			return err
		}
		return store.SetSetting(ctx, a.Store.W, k, fmt.Sprintf("%x:%x", ct, dek))
	}
	if err != nil {
		return err
	}
	var ct, dek []byte
	if _, err := fmt.Sscanf(v, "%x:%x", &ct, &dek); err != nil {
		return fmt.Errorf("corrupt master key check: %w", err)
	}
	if _, err := a.Keyring.Open(ct, dek, []byte(k)); err != nil {
		if p, ok := strings.CutPrefix(a.Config.MasterKey, "file:"); ok {
			if _, err := os.Stat(p + rekey.PendingSuffix); err == nil {
				return fmt.Errorf("the master key (%s) does not match this database: a master key change was interrupted. "+
					"Run `ceci kek rotate` again to finish it", a.Keyring.ID())
			}
		}
		return fmt.Errorf("the master key (%s) does not match this database", a.Keyring.ID())
	}
	return nil
}

// Certs returns the certificate manager, creating the internal CA on first use.
func (a *App) Certs(ctx context.Context) (*certs.Manager, error) {
	m := certs.New(a.Store, a.Keyring, a.Audit, a.Config, a.Log)
	m.SetTrustSink(trust.TableSink{}) // the server replaces it with one that also streams
	if err := m.EnsureCA(ctx); err != nil {
		return nil, err
	}
	return m, nil
}

// License returns the license controller with the active license loaded.
// Its webhooks are the certificate notification webhooks.
func (a *App) License(ctx context.Context, cm *certs.Manager) (*license.Controller, error) {
	vendor, err := license.LoadTrust(a.Config.License.TrustBundle)
	if err != nil {
		return nil, err
	}
	if vendor.Note != "" {
		a.Log.Warn(vendor.Note)
	}
	link := ""
	if a.Config.PublicURL != "" {
		link = strings.TrimRight(a.Config.PublicURL, "/") + "/settings/license"
	}
	c := license.New(license.Options{Store: a.Store, Audit: a.Audit, Log: a.Log, Trust: vendor,
		Instance: func() string { return cm.CAInfo().Fingerprint },
		Notify: func(ctx context.Context, n license.Notice) error {
			return cm.Notify(ctx, certs.Notice{Event: n.Event, License: n.LicenseID, Status: string(n.State), DaysLeft: n.DaysLeft,
				NotAfter: time.UnixMilli(n.NotAfter).UTC().Format(time.RFC3339), Text: n.Text, URL: link})
		}})
	c.SetTrustSink(trust.TableSink{}) // the server replaces it with one that also streams
	if err := c.Load(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

func (a *App) Close() {
	a.Store.Close()
	for _, c := range a.closers {
		c.Close()
	}
}

// Bootstrap creates the first owner and default environments if no principals
// exist. It returns the generated password when one was created.
func (a *App) Bootstrap(ctx context.Context, user, password string) (created bool, pw string, err error) {
	var n int
	if err := a.Store.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM principals").Scan(&n); err != nil {
		return false, "", err
	}
	if n > 0 {
		return false, "", nil
	}
	if user == "" {
		user = "admin"
	}
	if password == "" {
		password = crypto.RandomToken(15)
	}
	err = a.Store.Tx(ctx, func(tx *store.Tx) error {
		if _, err := auth.CreatePrincipal(ctx, tx, "user", user, "", password,
			[]auth.Binding{{Role: "owner", Scope: "*"}}); err != nil {
			return err
		}
		now := store.Now()
		for i, e := range []struct {
			name, color string
			prot        bool
		}{{"dev", "#3b82f6", false}, {"staging", "#f59e0b", false}, {"prod", "#ef4444", true}} {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO environments(project_id, name, color, protected, position, created_at)
				VALUES(1,?,?,?,?,?)`, e.name, e.color, e.prot, i+1, now); err != nil {
				return err
			}
		}
		return a.Audit.LogTx(ctx, tx, audit.Event{Action: "system.bootstrap", Resource: "principal/" + user,
			ActorName: "system", ActorKind: "system", Detail: map[string]any{"environments": []string{"dev", "staging", "prod"}}})
	})
	if err != nil {
		return false, "", err
	}
	return true, password, nil
}
