package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evalab/honeyport/internal/config"
)

func TestLoad(t *testing.T) {
	t.Parallel()

	base := `{"listen_ip":"127.0.0.1","listeners":[{"module":"ssh","port":2222}]}`
	duplicate := `{"listen_ip":"127.0.0.1","listeners":[` +
		`{"module":"ssh","port":2222},{"module":"ftp","port":2222}]}`
	unknownField := `{"listen_ip":"127.0.0.1",` +
		`"listeners":[{"module":"ssh","port":2222}],"unknown":true}`

	for _, tc := range []struct{ name, data, want string }{
		{"valid", base, ""},
		{"duplicate", duplicate, "duplicate"},
		{"unknown_field", unknownField, "unknown field"},
		{"bad_ip", strings.Replace(base, "127.0.0.1", "localhost", 1), "listen_ip"},
		{"trailing_json", base + ` {}`, "multiple JSON values"},
		{
			"unknown_scenario",
			`{"listen_ip":"127.0.0.1","listeners":[{"module":"http","port":8080,"scenarios":["missing"]}]}`,
			"scenario",
		},
		{
			"rdp_early_tls",
			`{"listen_ip":"127.0.0.1","listeners":[{"module":"rdp","port":3389,"tls":{"cert":"a","key":"b"}}]}`,
			"TLS",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkLoad(t, tc.data, tc.want)
		})
	}
}

func checkLoad(t *testing.T, data, want string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")

	err := os.WriteFile(path, []byte(data), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = config.Load(path)
	if want == "" && err != nil {
		t.Fatal(err)
	}

	if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Fatalf("got %v, want %q", err, want)
	}
}
