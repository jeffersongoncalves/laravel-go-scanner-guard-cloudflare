package scannerguardcloudflare_test

import (
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"

	sg "github.com/jeffersongoncalves/laravel-go-scanner-guard"
	sgcloudflare "github.com/jeffersongoncalves/laravel-go-scanner-guard-cloudflare"
)

type obj = map[string]any

func TestPrefixesCloudflareAccepts(t *testing.T) {
	for ip, want := range map[string]bool{"203.0.113.7": true, "10.0.0.0/8": true, "0.0.0.0/0": false,
		"2001:db8::/32": true, "2001:db8::/11": false} {
		if sgcloudflare.Accepts(ip) != want {
			t.Errorf("%s", ip)
		}
	}
}

func newApp(t *testing.T, env map[string]string) (*laraveltest.Client, sg.DenylistSink) {
	t.Helper()
	sink := sgcloudflare.New()
	client := laraveltest.New(t, laravel.Options{Packages: []laravel.Package{
		sg.New(func(cfg *sg.Config) { cfg.Sinks = append(cfg.Sinks, sink) }), sink,
	}}, laraveltest.Env(env))
	sinks := sg.From(client.Context()).Sinks()
	if len(sinks) != 1 || sinks[0].Name() != "cloudflare" {
		t.Fatalf("sinks = %v", sinks)
	}
	return client, sinks[0]
}

var credentials = map[string]string{
	"SCANNER_GUARD_CLOUDFLARE_API_TOKEN":  "cf-token",
	"SCANNER_GUARD_CLOUDFLARE_ACCOUNT_ID": "acc",
	"SCANNER_GUARD_CLOUDFLARE_LIST_ID":    "list",
}

func TestReplacesTheListOncePerChange(t *testing.T) {
	client, sink := newApp(t, credentials)
	fake := httpclienttest.New(client).
		Respond("*/rules/lists/list/items", httpclienttest.JSON(obj{"success": true, "result": obj{"operation_id": "op1"}})).
		Respond("*/bulk_operations/op1", httpclienttest.JSON(obj{"success": true, "result": obj{"status": "completed"}}))
	ctx := client.Context()
	at := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	entries := []sg.DenylistEntry{
		{IP: "185.177.72.0/24", Reason: "static"},
		{IP: "0.0.0.0/0", Reason: "static"},
		{IP: "203.0.113.7", Reason: "scanner_path", ExpiresAt: &at},
	}
	if err := sink.Sync(ctx, entries); err != nil {
		t.Fatal(err)
	}
	sent := fake.Sent()
	if len(sent) != 2 || sent[0].Method != "PUT" || !sent[0].HasHeader("Authorization", "Bearer cf-token") ||
		!strings.HasSuffix(sent[0].URL, "/client/v4/accounts/acc/rules/lists/list/items") {
		t.Fatalf("sent = %+v", sent)
	}
	want := `[{"ip":"185.177.72.0/24","comment":"static"},{"ip":"203.0.113.7","comment":"scanner_path, expires 2026-11-20T10:00:00Z"}]`
	if string(sent[0].Body) != want {
		t.Errorf("body = %s", sent[0].Body)
	}

	if err := sink.Sync(ctx, entries); err != nil {
		t.Fatal(err)
	}
	fake.AssertSentCount(2) // unchanged list: no API call
}

func TestErrorsAreReturnedAndRetried(t *testing.T) {
	client, sink := newApp(t, credentials)
	fake := httpclienttest.New(client).Respond("*", httpclienttest.JSON(obj{"success": false,
		"errors": []obj{{"message": "Authentication error"}}}).WithStatus(403))
	ctx := client.Context()
	entries := []sg.DenylistEntry{{IP: "203.0.113.7", Reason: "static"}}
	if err := sink.Sync(ctx, entries); err == nil || !strings.Contains(err.Error(), "Authentication error") {
		t.Errorf("err = %v", err)
	}
	if err := sink.Sync(ctx, entries); err == nil {
		t.Error("second sync passed")
	}
	fake.AssertSentCount(2) // nothing cached after a failure
}

func TestMissingCredentialsFailWithoutCalling(t *testing.T) {
	client, sink := newApp(t, nil)
	fake := httpclienttest.New(client)
	if err := sink.Sync(client.Context(), nil); err == nil {
		t.Error("no error")
	}
	fake.AssertNothingSent()
}
