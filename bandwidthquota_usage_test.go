package argus

import (
	"encoding/binary"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
	"go.uber.org/zap"
)

const testLoadTimeout = 10 * time.Second

func TestPrefixUsageRollingWindowsAndRetry(t *testing.T) {
	usage := new(prefixUsage)
	usage.add(100, 4)
	usage.add(110, 6)
	usage.add(120, 10)

	window := quotaWindow{duration: 20 * time.Second, limit: 10, label: "20s"}
	used, retry, blocked := usage.retryAfter(120, window)
	if !blocked || used != 16 || retry != 20*time.Second {
		t.Fatalf("at t=120 got used=%d retry=%s blocked=%v", used, retry, blocked)
	}

	used, retry, blocked = usage.retryAfter(130, window)
	if !blocked || used != 10 || retry != 10*time.Second {
		t.Fatalf("at t=130 got used=%d retry=%s blocked=%v", used, retry, blocked)
	}

	used, retry, blocked = usage.retryAfter(140, window)
	if blocked || used != 0 || retry != 0 {
		t.Fatalf("at t=140 got used=%d retry=%s blocked=%v", used, retry, blocked)
	}
}

func TestLongestRetryCoversEveryViolatedWindow(t *testing.T) {
	violations := []violation{
		{retry: 5 * time.Hour},
		{retry: 7 * 24 * time.Hour},
		{retry: 30 * 24 * time.Hour},
	}
	if got := longestRetry(violations); got != 30*24*time.Hour {
		t.Fatalf("longest retry = %s", got)
	}
}

func TestPrefixUsagePruneRebasesCumulativeTotals(t *testing.T) {
	usage := new(prefixUsage)
	usage.add(100, 100)
	usage.add(200, 5)
	usage.add(300, 7)
	usage.prune(100)
	used, _ := usage.usageSince(0)
	if used != 12 {
		t.Fatalf("usage after prune = %d, want 12", used)
	}
}

func TestUsageManagerPersistsSecondBuckets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quota.db")
	now := time.Now().Truncate(time.Second)
	manager := newUsageManager(path, minimumRetention, rotationPolicy{}, zap.NewNop())
	freezeClock(manager, now)
	manager.record("192.0.2.0/24", 7)
	manager.record("192.0.2.0/24", 5)
	manager.close()

	reloaded := newUsageManager(path, minimumRetention, rotationPolicy{}, zap.NewNop())
	freezeClock(reloaded, now)
	if !reloaded.waitLoaded(testLoadTimeout) {
		t.Fatal("history did not load")
	}
	violations := reloaded.check("192.0.2.0/24", []quotaWindow{{
		duration: time.Hour,
		limit:    12,
		label:    "1h",
	}})
	if len(violations) != 1 || violations[0].used != 12 {
		t.Fatalf("reloaded violations = %#v", violations)
	}
	reloaded.close()
}

func TestUsageManagerFailsOpenWithoutPersistentState(t *testing.T) {
	manager := newUsageManager("/proc/caddy-quota/state.db", minimumRetention, rotationPolicy{}, zap.NewNop())
	if manager.persistent.Load() || manager.currentDB() != nil {
		t.Fatal("manager unexpectedly opened persistent state")
	}
	if !manager.waitLoaded(time.Second) || !manager.loaded.Load() {
		t.Fatal("in-memory manager did not report loaded immediately")
	}
	manager.record("2001:db8::/64", 10)
	violations := manager.check("2001:db8::/64", []quotaWindow{{
		duration: time.Hour,
		limit:    10,
		label:    "1h",
	}})
	if len(violations) != 1 {
		t.Fatalf("in-memory enforcement did not work: %#v", violations)
	}
	manager.close()
}

// Provision must return before history is read, and traffic recorded while
// history loads must be merged with the persisted buckets rather than
// replacing them or being lost.
func TestUsageManagerLoadsHistoryAsynchronouslyAndMergesLiveTraffic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quota.db")
	now := time.Now().Truncate(time.Second)
	writeUsageRecords(t, path, map[string]map[int64]uint64{
		"192.0.2.0/24":    {now.Unix() - 600: 100, now.Unix(): 1},
		"198.51.100.0/24": {now.Unix() - 60: 20},
	})

	manager := buildUsageManager(path, minimumRetention, rotationPolicy{}, zap.NewNop())
	freezeClock(manager, now)
	if err := manager.open(); err != nil {
		t.Fatal(err)
	}
	if manager.loaded.Load() {
		t.Fatal("history reported loaded before the loader ran")
	}
	// Live traffic observed while the loader has not run yet.
	manager.record("192.0.2.0/24", 5)
	manager.record("203.0.113.0/24", 9)
	if got := usedBytes(manager, "192.0.2.0/24"); got != 5 {
		t.Fatalf("pre-load usage = %d, want live-only 5", got)
	}
	manager.start()
	if !manager.waitLoaded(testLoadTimeout) {
		t.Fatal("history did not load")
	}

	if got := usedBytes(manager, "192.0.2.0/24"); got != 106 {
		t.Fatalf("merged usage = %d, want 106", got)
	}
	if got := usedBytes(manager, "198.51.100.0/24"); got != 20 {
		t.Fatalf("loaded-only usage = %d, want 20", got)
	}
	if got := usedBytes(manager, "203.0.113.0/24"); got != 9 {
		t.Fatalf("live-only usage = %d, want 9", got)
	}
	manager.close()

	// The merged total for the colliding second must be what was persisted.
	if got := readUsageRecords(t, path)["192.0.2.0/24"][now.Unix()]; got != 6 {
		t.Fatalf("persisted colliding bucket = %d, want 6", got)
	}
}

func TestUsageManagerDeletesExpiredRecordsWhileLoading(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quota.db")
	now := time.Now().Truncate(time.Second)
	expired := now.Add(-minimumRetention - time.Hour).Unix()
	writeUsageRecords(t, path, map[string]map[int64]uint64{
		"192.0.2.0/24": {expired: 1 << 30, now.Unix() - 30: 4},
	})

	manager := newUsageManager(path, minimumRetention, rotationPolicy{}, zap.NewNop())
	freezeClock(manager, now)
	if !manager.waitLoaded(testLoadTimeout) {
		t.Fatal("history did not load")
	}
	if got := usedBytes(manager, "192.0.2.0/24"); got != 4 {
		t.Fatalf("usage = %d, want 4 (expired record must be ignored)", got)
	}
	manager.close()

	records := readUsageRecords(t, path)["192.0.2.0/24"]
	if _, stillThere := records[expired]; stillThere {
		t.Fatal("expired record survived loading")
	}
	if records[now.Unix()-30] != 4 {
		t.Fatalf("records after load = %#v", records)
	}
}

func TestRotationDeleteRewritesDatabaseAndKeepsUsageRecordedDuringRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quota.db")
	now := time.Now().Truncate(time.Second)
	manager := newUsageManager(path, minimumRetention, rotationPolicy{strategy: rotationDelete, interval: time.Hour}, zap.NewNop())
	freezeClock(manager, now)
	if !manager.waitLoaded(testLoadTimeout) {
		t.Fatal("history did not load")
	}
	manager.record("192.0.2.0/24", 7)
	manager.flush()
	manager.beforeSwap = func() {
		manager.record("192.0.2.0/24", 3) // Arrives after the snapshot, before the swap.
	}

	manager.rotateAt(now)
	if last := manager.lastRotation(); !last.Equal(now) {
		t.Fatalf("last rotation = %s, want %s", last, now)
	}
	if _, err := filepath.Glob(path + ".rotate.tmp"); err != nil {
		t.Fatal(err)
	}
	if fileSize(path+".rotate.tmp") != 0 {
		t.Fatal("temporary snapshot was left behind")
	}
	manager.flush()
	manager.close()
	if got := readUsageRecords(t, path)["192.0.2.0/24"][now.Unix()]; got != 10 {
		t.Fatalf("persisted bucket after rotation = %d, want 10", got)
	}

	reloaded := newUsageManager(path, minimumRetention, rotationPolicy{strategy: rotationDelete, interval: time.Hour}, zap.NewNop())
	freezeClock(reloaded, now)
	if !reloaded.waitLoaded(testLoadTimeout) {
		t.Fatal("history did not load")
	}
	if got := usedBytes(reloaded, "192.0.2.0/24"); got != 10 {
		t.Fatalf("usage after reopen = %d, want 10", got)
	}
	if last := reloaded.lastRotation(); !last.Equal(now) {
		t.Fatalf("persisted last rotation = %s, want %s", last, now)
	}
	reloaded.mu.Lock()
	next := reloaded.nextRotation
	reloaded.mu.Unlock()
	if !next.Equal(now.Add(time.Hour)) {
		t.Fatalf("next rotation after reopen = %s, want %s", next, now.Add(time.Hour))
	}
	reloaded.close()
}

func TestRotationBackupArchivesCompressedSnapshotsAndPrunesOldOnes(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "quota.db")
	backups := filepath.Join(directory, "archive")
	policy := rotationPolicy{strategy: rotationBackup, interval: time.Hour, directory: backups, keep: 2, compression: compressionSpec{method: compressionZstd, level: 3}}
	now := time.Now().Truncate(time.Second)
	manager := newUsageManager(path, minimumRetention, policy, zap.NewNop())
	freezeClock(manager, now)
	if !manager.waitLoaded(testLoadTimeout) {
		t.Fatal("history did not load")
	}
	manager.record("192.0.2.0/24", 42)

	for i := range 3 {
		manager.rotateAt(now.Add(time.Duration(i) * time.Hour))
	}
	manager.close()

	names, err := filepath.Glob(filepath.Join(backups, "quota.db.*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 {
		t.Fatalf("backups = %v, want the newest 2", names)
	}
	newest := filepath.Join(backups, backupFileName("quota.db", now.Add(2*time.Hour), compressionSpec{method: compressionZstd, level: 3}))
	if names[1] != newest {
		t.Fatalf("newest backup = %s, want %s", names[1], newest)
	}

	restored := filepath.Join(directory, "restored.db")
	decompressZstdFile(t, newest, restored)
	if got := readUsageRecords(t, restored)["192.0.2.0/24"][now.Unix()]; got != 42 {
		t.Fatalf("restored bucket = %d, want 42", got)
	}
	last, err := readLastRotationAt(restored)
	if err != nil || !last.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("restored last rotation = %s err=%v", last, err)
	}
}

func TestRotationWaitsForHistoryLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quota.db")
	now := time.Now().Truncate(time.Second)
	writeUsageRecords(t, path, map[string]map[int64]uint64{"192.0.2.0/24": {now.Unix() - 5: 8}})
	manager := buildUsageManager(path, minimumRetention, rotationPolicy{strategy: rotationDelete, interval: time.Hour}, zap.NewNop())
	freezeClock(manager, now)
	if err := manager.open(); err != nil {
		t.Fatal(err)
	}
	manager.rotateAt(now) // Must be a no-op: rewriting from an empty memory would lose history.
	if !manager.lastRotation().IsZero() {
		t.Fatal("rotation ran before history was loaded")
	}
	manager.start()
	if !manager.waitLoaded(testLoadTimeout) {
		t.Fatal("history did not load")
	}
	manager.close()
	if got := readUsageRecords(t, path)["192.0.2.0/24"][now.Unix()-5]; got != 8 {
		t.Fatalf("history after aborted rotation = %d, want 8", got)
	}
}

func TestRotationSchedulePersistsAcrossRestarts(t *testing.T) {
	manager := buildUsageManager(filepath.Join(t.TempDir(), "quota.db"), minimumRetention, rotationPolicy{strategy: rotationDelete, interval: 24 * time.Hour}, zap.NewNop())
	now := time.Now()
	manager.scheduleRotationLocked(now, now.Add(-30*time.Hour))
	if !manager.nextRotation.Equal(now) {
		t.Fatalf("overdue rotation scheduled at %s, want immediately (%s)", manager.nextRotation, now)
	}
	manager.scheduleRotationLocked(now, now.Add(-6*time.Hour))
	if want := now.Add(18 * time.Hour); !manager.nextRotation.Equal(want) {
		t.Fatalf("next rotation = %s, want %s", manager.nextRotation, want)
	}
	manager.setRotation(rotationPolicy{})
	if !manager.nextRotation.IsZero() {
		t.Fatal("disabling rotation left a schedule behind")
	}
}

func freezeClock(manager *usageManager, now time.Time) {
	manager.mu.Lock()
	manager.lastNow.Store(now.Unix())
	manager.now = func() time.Time { return now }
	manager.mu.Unlock()
}

func usedBytes(manager *usageManager, prefix string) uint64 {
	violations := manager.check(prefix, []quotaWindow{{duration: minimumRetention, limit: 1, label: "all"}})
	if len(violations) == 0 {
		return 0
	}
	return violations[0].used
}

func writeUsageRecords(t *testing.T, path string, records map[string]map[int64]uint64) {
	t.Helper()
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: persistenceTimeout})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	err = db.Update(func(tx *bolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists(usageBucketName)
		if err != nil {
			return err
		}
		for prefix, seconds := range records {
			for second, amount := range seconds {
				value := make([]byte, 8)
				binary.BigEndian.PutUint64(value, amount)
				if err := bucket.Put(encodeKey(prefix, second), value); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func readUsageRecords(t *testing.T, path string) map[string]map[int64]uint64 {
	t.Helper()
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: persistenceTimeout, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	records := make(map[string]map[int64]uint64)
	err = db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(usageBucketName)
		if bucket == nil {
			return nil
		}
		return bucket.ForEach(func(key, value []byte) error {
			prefix, second, err := decodeKey(key)
			if err != nil {
				return err
			}
			if records[prefix] == nil {
				records[prefix] = make(map[int64]uint64)
			}
			records[prefix][second] = binary.BigEndian.Uint64(value)
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	return records
}

func readLastRotationAt(path string) (time.Time, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: persistenceTimeout, ReadOnly: true})
	if err != nil {
		return time.Time{}, err
	}
	defer db.Close()
	return readLastRotation(db)
}
