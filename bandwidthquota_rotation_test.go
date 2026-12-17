package argus

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/klauspost/compress/zstd"
)

func TestUnmarshalCaddyfileRotationBlock(t *testing.T) {
	dispenser := caddyfile.NewTestDispenser(`
bandwidth_quota {
 state_path /tmp/quota.db
 ipv4_prefix 24
 ipv6_prefix 64
 window 5h 10GiB
 rotation backup {
  interval 12h
  directory /var/backups/quota
  keep 3
  compression xz:6
 }
}
`)
	handler := new(BandwidthQuota)
	if err := handler.UnmarshalCaddyfile(dispenser); err != nil {
		t.Fatal(err)
	}
	if err := handler.Validate(); err != nil {
		t.Fatal(err)
	}
	want := &BandwidthQuotaRotation{Strategy: "backup", Interval: caddy.Duration(12 * time.Hour), Directory: "/var/backups/quota", Keep: 3, Compression: "xz:6"}
	if *handler.Rotation != *want {
		t.Fatalf("rotation = %#v, want %#v", handler.Rotation, want)
	}
	policy, err := handler.Rotation.policy("/tmp/quota.db")
	if err != nil {
		t.Fatal(err)
	}
	if policy.strategy != rotationBackup || policy.interval != 12*time.Hour || policy.directory != "/var/backups/quota" || policy.keep != 3 || policy.compression != (compressionSpec{method: compressionXz, level: 6}) {
		t.Fatalf("policy = %#v", policy)
	}
}

func TestRotationPolicyDefaults(t *testing.T) {
	rotation := &BandwidthQuotaRotation{Strategy: "backup"}
	if err := rotation.validate(); err != nil {
		t.Fatal(err)
	}
	policy, err := rotation.policy("/data/bandwidth-quota.db")
	if err != nil {
		t.Fatal(err)
	}
	if policy.interval != defaultRotationInterval || policy.keep != defaultBackupKeep || policy.compression != (compressionSpec{method: compressionZstd, level: 3}) || policy.directory != "/data/bandwidth-quota.db.backups" {
		t.Fatalf("defaults = %#v", policy)
	}

	deletePolicy, err := (&BandwidthQuotaRotation{Strategy: "delete"}).policy("/data/bandwidth-quota.db")
	if err != nil {
		t.Fatal(err)
	}
	if deletePolicy.strategy != rotationDelete || deletePolicy.interval != defaultRotationInterval || deletePolicy.directory != "" {
		t.Fatalf("delete policy = %#v", deletePolicy)
	}
	if policy, err := (*BandwidthQuotaRotation)(nil).policy("/data/bandwidth-quota.db"); err != nil || policy.enabled() {
		t.Fatalf("nil rotation policy = %#v err=%v", policy, err)
	}
}

func TestRotationValidation(t *testing.T) {
	cases := map[string]BandwidthQuotaRotation{
		"unknown strategy":        {Strategy: "compact"},
		"interval too short":      {Strategy: "delete", Interval: caddy.Duration(30 * time.Second)},
		"negative keep":           {Strategy: "backup", Keep: -1},
		"unknown compression":     {Strategy: "backup", Compression: "brotli"},
		"compression level range": {Strategy: "backup", Compression: "zstd:99"},
		"level on none":           {Strategy: "backup", Compression: "none:1"},
		"delete with directory":   {Strategy: "delete", Directory: "/tmp"},
		"delete with keep":        {Strategy: "delete", Keep: 2},
	}
	for name, rotation := range cases {
		if err := rotation.validate(); err == nil {
			t.Errorf("%s: validation unexpectedly passed", name)
		}
	}
	dispenser := caddyfile.NewTestDispenser(`
bandwidth_quota {
 state_path /tmp/quota.db
 window 5h 10GiB
 rotation
}
`)
	if err := new(BandwidthQuota).UnmarshalCaddyfile(dispenser); err == nil || !strings.Contains(err.Error(), "strategy") {
		t.Fatalf("rotation without strategy error = %v", err)
	}
}

func TestPruneBackupsOnlyTouchesMatchingArchives(t *testing.T) {
	directory := t.TempDir()
	manager := buildUsageManager(filepath.Join(directory, "quota.db"), minimumRetention, rotationPolicy{}, nil)
	base := time.Date(2026, 9, 7, 3, 0, 0, 0, time.UTC)
	for i := range 4 {
		name := backupFileName("quota.db", base.Add(time.Duration(i)*time.Hour), compressionSpec{method: compressionZstd, level: 3})
		if err := os.WriteFile(filepath.Join(directory, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"quota.db", "quota.db.20260907T000000Z.zst.partial", "other.db.20260907T000000Z.zst", "quota.db.notes"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	removed, err := manager.pruneBackups(rotationPolicy{directory: directory, keep: 2})
	if err != nil {
		t.Fatal(err)
	}
	if removed != 3 { // two oldest archives + one stale partial
		t.Fatalf("removed = %d, want 3", removed)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	want := []string{
		"other.db.20260907T000000Z.zst",
		"quota.db",
		"quota.db.20260907T050000Z.zst",
		"quota.db.20260907T060000Z.zst",
		"quota.db.notes",
	}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("remaining = %v, want %v", names, want)
	}
}

func decompressZstdFile(t *testing.T, source, target string) {
	t.Helper()
	input, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	decoder, err := zstd.NewReader(input)
	if err != nil {
		t.Fatal(err)
	}
	defer decoder.Close()
	output, err := os.Create(target)
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	if _, err := io.Copy(output, decoder); err != nil {
		t.Fatal(err)
	}
}
