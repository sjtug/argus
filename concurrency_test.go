package argus

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestGlobalBanLongestLivePrefix(t *testing.T) {
	a := new(App)
	defer a.Stop()
	now := time.Now()
	for _, tc := range []struct{ ip, wide, middle, host string }{
		{"::ffff:192.0.2.33", "192.0.0.0/17", "192.0.2.32/28", "192.0.2.33/32"},
		{"2001:db8:1:2::abcd", "2001:db8:1::/48", "2001:db8:1:2::/80", "2001:db8:1:2::abcd/128"},
	} {
		addr := netip.MustParseAddr(tc.ip)
		a.SyncGlobalBans([]banRecord{
			{Prefix: tc.wide, Policy: "wide", Scope: banScopeGlobal, Permanent: true},
			{Prefix: tc.middle, Policy: "middle", Scope: banScopeGlobal, ExpiresAt: now.Unix() + 120},
			{Prefix: tc.host, Policy: "short", Scope: banScopeGlobal, ExpiresAt: now.Unix() + 10},
			{Prefix: tc.host, Policy: "long", Scope: banScopeGlobal, ExpiresAt: now.Unix() + 60},
		})
		for _, want := range []struct {
			after  time.Duration
			policy string
		}{{20 * time.Second, "long"}, {time.Minute, "middle"}, {2 * time.Minute, "wide"}} {
			if got, ok := a.CheckGlobalBan(addr, now.Add(want.after)); !ok || got.Policy != want.policy {
				t.Fatalf("%v at %v: %+v, want %s", addr, want.after, got, want.policy)
			}
		}
		a.RemoveGlobalBan("long", tc.host)
		if got, ok := a.CheckGlobalBan(addr, now); !ok || got.Policy != "short" {
			t.Fatalf("lost policy on same prefix: %+v", got)
		}
		a.RemoveGlobalBan("wide", tc.wide)
		if _, ok := a.CheckGlobalBan(addr, now.Add(time.Hour)); ok {
			t.Fatal("all matching bans expired")
		}
	}
	if _, ok := a.CheckGlobalBan(netip.MustParseAddr("198.51.100.1"), now); ok {
		t.Fatal("nonmatching address was banned")
	}
}

func TestConcurrentBanSnapshots(t *testing.T) {
	a := new(App)
	defer a.Stop()
	m := buildUsageManager("", minimumRetention, rotationPolicy{}, zap.NewNop())
	addr := netip.MustParseAddr("198.51.100.1")
	permanent := banRecord{Policy: "base", Prefix: "198.51.100.0/25", Scope: banScopeGlobal, Permanent: true}
	dynamic := banRecord{Policy: "test", Prefix: "198.51.100.1/32", Scope: banScopeGlobal, Permanent: true}
	m.upsertBan(permanent)
	a.UpsertGlobalBan(permanent)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 500 {
				if rec, ok := a.CheckGlobalBan(addr, time.Now()); !ok || (rec != permanent && rec != dynamic) {
					t.Errorf("incomplete global snapshot: %+v", rec)
					return
				}
				if rec, ok := m.checkBan(permanent.Policy, permanent.Prefix); !ok || rec != permanent {
					t.Error("permanent ban disappeared")
					return
				}
				if rec, ok := m.checkBan(dynamic.Policy, dynamic.Prefix); ok && rec != dynamic {
					t.Error("torn ban record")
					return
				}
				if _, ok := m.checkBan("other", dynamic.Prefix); ok {
					t.Error("policy leaked")
					return
				}
			}
		})
	}
	for range 100 {
		a.UpsertGlobalBan(dynamic)
		m.upsertBan(dynamic)
		a.RemoveGlobalBan(dynamic.Policy, dynamic.Prefix)
		m.removeBan(dynamic.Policy, dynamic.Prefix, false)
	}
	wg.Wait()
	dynamic.Permanent = false
	dynamic.ExpiresAt = time.Now().Unix() - 1
	m.upsertBan(dynamic)
	if _, ok := m.checkBan(dynamic.Policy, dynamic.Prefix); ok {
		t.Fatal("expired ban matched before prune")
	}
	m.prune()
	if len(*m.banSnap.Load()) != 1 {
		t.Fatal("pruning did not publish a new snapshot")
	}
}

func TestMMDBLookupConcurrentReloadAndClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reader.mmdb")
	hit := netip.MustParseAddr("192.0.2.8")
	writeTestMMDB(t, path, "test", hit, map[string]any{"tag": "ok"})
	r, err := newMMDBReader(path, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var workers, ready sync.WaitGroup
	stop := make(chan struct{})
	for i := range 16 {
		ready.Add(1)
		workers.Go(func() {
			miss := netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})
			ready.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				rec, err := r.Lookup(hit)
				if err != nil || (rec != nil && rec.(map[string]any)["tag"] != "ok") {
					t.Errorf("hit = %v (%v)", rec, err)
					return
				}
				if rec, err := r.Lookup(miss); err != nil || rec != nil {
					t.Errorf("miss = %v (%v)", rec, err)
					return
				}
			}
		})
	}
	ready.Wait()
	for range 30 {
		if err := r.reload(); err != nil {
			t.Error(err)
			break
		}
	}
	workers.Go(func() {
		if err := r.reload(); err != nil && !errors.Is(err, os.ErrClosed) {
			t.Error(err)
		}
	})
	r.Close()
	close(stop)
	workers.Wait()
	if err := r.reload(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed reader reopened: %v", err)
	}
	if rec, err := r.Lookup(hit); err != nil || rec != nil {
		t.Fatalf("lookup after close: %v %v", rec, err)
	}
}

func TestRotationIncludesConcurrentStrikeAndBanChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quota.db")
	m := newUsageManager(path, minimumRetention, rotationPolicy{}, zap.NewNop())
	if !m.waitLoaded(testLoadTimeout) {
		m.close()
		t.Fatal("history not loaded")
	}
	const old, added, partial = "192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32"
	sp := strikePolicy{enabled: true, threshold: 1, permanent: true, scope: banScopePolicy}
	m.recordStrike("test", old, sp, "")
	m.beforeSwap = func() {
		m.removeBan("test", old, true)
		m.recordStrike("test", added, sp, "")
		sp.threshold = 2
		m.recordStrike("test", partial, sp, "")
	}
	m.rotateAt(time.Now())
	m.close()
	if m.lastRotation().IsZero() {
		t.Fatal("rotation failed")
	}
	reloaded := newUsageManager(path, minimumRetention, rotationPolicy{}, zap.NewNop())
	defer reloaded.close()
	if _, ok := reloaded.checkBan("test", old); ok {
		t.Fatal("rotation resurrected deleted ban")
	}
	if _, ok := reloaded.checkBan("test", added); !ok {
		t.Fatal("rotation lost new ban")
	}
	if out := reloaded.recordStrike("test", partial, sp, ""); !out.BannedNow || out.StrikeCount != 2 {
		t.Fatalf("lost concurrent strike: %+v", out)
	}
	if out := reloaded.recordStrike("test", old, sp, ""); out.BannedNow || out.StrikeCount != 1 {
		t.Fatalf("resurrected deleted strike: %+v", out)
	}
}

func TestShardedUsageConcurrentFlushPruneRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quota.db")
	clock := &syncClock{t: time.Now().Add(-minimumRetention - time.Hour).Truncate(time.Second)}
	m := buildUsageManager(path, minimumRetention, rotationPolicy{}, zap.NewNop())
	m.now = clock.Now
	m.lastNow.Store(clock.Now().Unix())
	if err := m.open(); err != nil {
		t.Fatal(err)
	}
	m.start()
	if !m.waitLoaded(testLoadTimeout) {
		m.close()
		t.Fatal("history not loaded")
	}
	// Pick one key per shard and persist a bucket that should be pruned.
	keys := make([]string, 0, len(m.shards))
	seen := make(map[*usageShard]bool)
	for i := 0; len(keys) < len(m.shards); i++ {
		key := fmt.Sprintf("policy|198.51.%d.%d/32", i/256, i%256)
		if s := m.shard(key); !seen[s] {
			seen[s] = true
			keys = append(keys, key)
			m.record(key, 1000)
		}
	}
	m.flush()
	now := clock.Advance(minimumRetention + time.Hour)
	var wg sync.WaitGroup
	const writers, rounds = 8, 50
	for range writers {
		wg.Go(func() {
			for range rounds {
				for _, key := range keys {
					m.record(key, 1)
					if usedBytes(m, key) == 0 {
						t.Error("live bucket lost during prune")
						return
					}
				}
			}
		})
	}
	wg.Go(func() {
		for range 12 {
			m.flush()
		}
	})
	wg.Go(func() {
		for range 8 {
			m.prune()
		}
	})
	wg.Go(func() {
		for range 3 {
			m.rotateAt(now)
		}
	})
	wg.Wait()
	m.close()
	if m.lastRotation().IsZero() {
		t.Fatal("rotation failed")
	}
	data := readUsageRecords(t, path)
	for _, key := range keys {
		if len(data[key]) != 1 || data[key][now.Unix()] != writers*rounds {
			t.Fatalf("persisted %s: %+v", key, data[key])
		}
	}
}

func BenchmarkCheckGlobalBan(b *testing.B) {
	a := new(App)
	now := time.Now()
	var bans []banRecord
	for i := range 4096 {
		bans = append(bans, banRecord{Policy: "b", Scope: banScopeGlobal, Prefix: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), Permanent: true})
	}
	bans = append(bans, banRecord{Policy: "narrow", Scope: banScopeGlobal, Prefix: "10.1.2.8/29", ExpiresAt: now.Unix() + 60})
	a.SyncGlobalBans(bans)
	for _, tc := range []struct {
		name, ip string
		hit      bool
	}{{"miss", "192.0.2.1", false}, {"cidr", "10.1.2.7", true}, {"expired_child", "10.1.2.9", true}} {
		b.Run(tc.name, func(b *testing.B) {
			addr := netip.MustParseAddr(tc.ip)
			at := now.Add(time.Hour)
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := a.CheckGlobalBan(addr, at); ok != tc.hit {
					b.Fatal("unexpected match")
				}
			}
		})
	}
}

func BenchmarkMMDBLookupParallel(b *testing.B) {
	path := filepath.Join(b.TempDir(), "bench.mmdb")
	hit := netip.MustParseAddr("192.0.2.1")
	writeTestMMDB(b, path, "test", hit, map[string]any{"tag": "test"})
	r, err := newMMDBReader(path, "test", nil)
	if err != nil {
		b.Fatal(err)
	}
	defer r.Close()
	var addresses [256]netip.Addr
	for i := range addresses {
		addresses[i] = netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
	}
	var seq atomic.Uint32
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := byte(seq.Add(17))
		for pb.Next() {
			if _, err := r.Lookup(addresses[i]); err != nil {
				b.Error(err)
				return
			}
			i++
		}
	})
}

func BenchmarkUsageRecordParallel(b *testing.B) {
	m := buildUsageManager("", minimumRetention, rotationPolicy{}, zap.NewNop())
	var keys [256]string
	for i := range keys {
		keys[i] = fmt.Sprintf("iso|192.0.2.%d/32", i)
	}
	var seq atomic.Uint32
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := byte(seq.Add(17))
		for pb.Next() {
			m.record(keys[i], 1024)
			i++
		}
	})
}
