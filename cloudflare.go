// Package scannerguardcloudflare is the Cloudflare denylist sink for laravel-go-scanner-guard: it
// keeps a Cloudflare Custom IP List in sync with the bans and IPBlocklist, so a WAF custom rule
// (ip.src in $list) blocks them at the edge, for every zone in the account.
package scannerguardcloudflare

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/httpclient"

	sg "github.com/jeffersongoncalves/laravel-go-scanner-guard"
)

// HashKey is the cache key of the SHA-256 of the last list Cloudflare completed.
const HashKey = "scanner-guard-cloudflare:synced-hash"

// Config holds the SCANNER_GUARD_CLOUDFLARE_* settings.
type Config struct {
	APIToken     string        // SCANNER_GUARD_CLOUDFLARE_API_TOKEN: "Account Filter Lists: Edit"
	AccountID    string        // SCANNER_GUARD_CLOUDFLARE_ACCOUNT_ID
	ListID       string        // SCANNER_GUARD_CLOUDFLARE_LIST_ID: a list the sink owns (it replaces the whole list)
	Timeout      time.Duration // SCANNER_GUARD_CLOUDFLARE_TIMEOUT, seconds per call, default 10
	PollAttempts int           // SCANNER_GUARD_CLOUDFLARE_POLL_ATTEMPTS, default 10
	PollInterval time.Duration // SCANNER_GUARD_CLOUDFLARE_POLL_INTERVAL, seconds, default 1
	BaseURL      string        // Cloudflare API, https://api.cloudflare.com/client/v4
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config {
	return Config{Timeout: 10 * time.Second, PollAttempts: 10, PollInterval: time.Second, BaseURL: "https://api.cloudflare.com/client/v4"}
}

// Accepts reports whether a Cloudflare list takes ip: IPv4 /8–/32 and IPv6 /12–/128 (a bare
// address is the longest prefix).
func Accepts(ip string) bool {
	address, prefix, found := strings.Cut(ip, "/")
	if !found {
		return true
	}
	bits, err := strconv.Atoi(prefix)
	return err == nil && bits >= map[bool]int{true: 12, false: 8}[strings.Contains(address, ":")]
}

// Item is one list item.
type Item struct {
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

// Items are the list items, one per accepted entry (the others are logged and skipped).
func Items(entries []sg.DenylistEntry) []Item {
	items := make([]Item, 0, len(entries))
	for _, entry := range entries {
		if !Accepts(entry.IP) {
			slog.Warn("scanner-guard-cloudflare: skipped an entry Cloudflare lists reject", "ip", entry.IP)
			continue
		}
		comment := entry.Reason
		if entry.ExpiresAt != nil {
			comment += ", expires " + entry.ExpiresAt.UTC().Format(time.RFC3339)
		}
		items = append(items, Item{IP: entry.IP, Comment: comment})
	}
	return items
}

// Sink is the package (it reads SCANNER_GUARD_CLOUDFLARE_*) and the denylist sink: register it
// and hand it to scanner-guard's Config.Sinks.
type Sink struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the sink. Configure functions run after the env is read.
func New(configure ...func(cfg *Config)) *Sink {
	s := &Sink{configure: configure}
	s.load(func(string) string { return "" })
	return s
}

func (s *Sink) load(env func(name string) string) {
	cfg := DefaultConfig()
	text := func(name string) string { return strings.TrimSpace(env("SCANNER_GUARD_CLOUDFLARE_" + name)) }
	number := func(name string, fallback int) int {
		if n, err := strconv.Atoi(text(name)); err == nil {
			return n
		}
		return fallback
	}
	cfg.APIToken, cfg.AccountID, cfg.ListID = text("API_TOKEN"), text("ACCOUNT_ID"), text("LIST_ID")
	cfg.Timeout = time.Duration(number("TIMEOUT", 10)) * time.Second
	cfg.PollAttempts = number("POLL_ATTEMPTS", cfg.PollAttempts)
	cfg.PollInterval = time.Duration(number("POLL_INTERVAL", 1)) * time.Second
	for _, configure := range s.configure {
		configure(&cfg)
	}
	s.config = cfg
}

// Register reads SCANNER_GUARD_CLOUDFLARE_*.
func (s *Sink) Register(app *laravel.Registrar) error {
	env := app.Env()
	s.load(func(name string) string { return env.String(name, "") })
	return nil
}

// Config returns the settings in use.
func (s *Sink) Config() Config { return s.config }

// Name is "cloudflare".
func (*Sink) Name() string { return "cloudflare" }

func (s *Sink) client() *httpclient.Client {
	return httpclient.BaseURL(strings.TrimRight(s.config.BaseURL, "/")).Token(s.config.APIToken).AcceptJSON().Timeout(s.config.Timeout)
}

func apiError(res *httpclient.Response) error {
	var body struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	message := res.Text()
	if json.Unmarshal(res.Body, &body) == nil && len(body.Errors) > 0 {
		message = body.Errors[0].Message
	}
	return fmt.Errorf("cloudflare API %d: %s", res.Status, message)
}

// Sync replaces the list with entries unless it already holds them. Missing credentials, an API
// error or a failed bulk operation is returned; nothing is cached then, so the next sync retries.
func (s *Sink) Sync(ctx context.Context, entries []sg.DenylistEntry) error {
	cfg := s.config
	if cfg.APIToken == "" || cfg.AccountID == "" || cfg.ListID == "" {
		return errors.New("set SCANNER_GUARD_CLOUDFLARE_API_TOKEN, _ACCOUNT_ID and _LIST_ID")
	}
	items := Items(entries)
	raw, err := json.Marshal(items)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	cache := sg.From(ctx).Cache(ctx)
	if synced, ok, err := cache.Get[string](ctx, HashKey); err != nil {
		return err
	} else if ok && synced == hash {
		return nil
	}

	// One PUT replaces the whole list; an empty list is sent as [] too.
	account := "/accounts/" + cfg.AccountID + "/rules/lists/"
	res, err := s.client().JSON(items).Put(ctx, account+cfg.ListID+"/items")
	if err != nil {
		return err
	}
	if res.Failed() {
		return apiError(res)
	}
	var put struct {
		Result struct {
			OperationID string `json:"operation_id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(res.Body, &put); err != nil {
		return err
	}

	attempts := max(cfg.PollAttempts, 1)
	for attempt := 1; attempt <= attempts; attempt++ {
		res, err := s.client().Get(ctx, account+"bulk_operations/"+put.Result.OperationID)
		if err != nil {
			return err
		}
		if res.Failed() {
			return apiError(res)
		}
		var op struct {
			Result struct {
				Status string `json:"status"`
				Error  string `json:"error"`
			} `json:"result"`
		}
		if err := json.Unmarshal(res.Body, &op); err != nil {
			return err
		}
		switch op.Result.Status {
		case "completed":
			// ponytail: a year stands in for forever.
			return cache.Put(ctx, HashKey, hash, 365*24*time.Hour)
		case "failed":
			return fmt.Errorf("cloudflare list replace failed: %s", cmp.Or(op.Result.Error, "unknown error"))
		}
		if attempt < attempts {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(cfg.PollInterval):
			}
		}
	}
	slog.WarnContext(ctx, "scanner-guard-cloudflare: list replace still pending, retrying on the next sync", "operation_id", put.Result.OperationID)
	return nil
}
