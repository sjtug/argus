package argus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
	"go.uber.org/zap"
)

const (
	flushInterval      = time.Second
	pruneInterval      = 10 * time.Minute
	minimumRetention   = 30 * 24 * time.Hour
	persistenceTimeout = time.Second

	// loadChunkSize bounds the number of records read per transaction while
	// history is loaded in the background, so flushes are never blocked behind
	// one multi-minute read transaction.
	loadChunkSize = 65536
	// deleteBatchSize bounds the number of expired keys removed per write
	// transaction.
	deleteBatchSize = 10000
)

var (
	usageBucketName = []byte("usage-v1")
	metaBucketName  = []byte("meta-v1")
	lastRotationKey = []byte("last_rotation")

	errLoadAborted = errors.New("bandwidth quota history load aborted")
	errNoDatabase  = errors.New("bandwidth quota state database is not open")
)

type quotaWindow struct {
	duration time.Duration
	limit    uint64
	label    string
}

type violation struct {
	window quotaWindow
	used   uint64
	retry  time.Duration
}

type usageBucket struct {
	second     int64
	bytes      uint64
	cumulative uint64
}

type prefixUsage struct {
	buckets []usageBucket
}

func (u *prefixUsage) add(second int64, amount uint64) uint64 {
	if len(u.buckets) == 0 || second > u.buckets[len(u.buckets)-1].second {
		cumulative := amount
		if len(u.buckets) > 0 {
			cumulative = saturatingAdd(u.buckets[len(u.buckets)-1].cumulative, amount)
		}
		u.buckets = append(u.buckets, usageBucket{second: second, bytes: amount, cumulative: cumulative})
		return amount
	}

	if second == u.buckets[len(u.buckets)-1].second {
		last := &u.buckets[len(u.buckets)-1]
		last.bytes = saturatingAdd(last.bytes, amount)
		last.cumulative = saturatingAdd(last.cumulative, amount)
		return last.bytes
	}

	index := sort.Search(len(u.buckets), func(i int) bool {
		return u.buckets[i].second >= second
	})
	if index < len(u.buckets) && u.buckets[index].second == second {
		u.buckets[index].bytes = saturatingAdd(u.buckets[index].bytes, amount)
	} else {
		u.buckets = append(u.buckets, usageBucket{})
		copy(u.buckets[index+1:], u.buckets[index:])
		u.buckets[index] = usageBucket{second: second, bytes: amount}
	}
	u.rebuildCumulative(index)
	return u.buckets[index].bytes
}

func (u *prefixUsage) rebuildCumulative(start int) {
	var cumulative uint64
	if start > 0 {
		cumulative = u.buckets[start-1].cumulative
	}
	for i := start; i < len(u.buckets); i++ {
		cumulative = saturatingAdd(cumulative, u.buckets[i].bytes)
		u.buckets[i].cumulative = cumulative
	}
}

func (u *prefixUsage) bucketTotal(second int64) (uint64, bool) {
	index := sort.Search(len(u.buckets), func(i int) bool {
		return u.buckets[i].second >= second
	})
	if index < len(u.buckets) && u.buckets[index].second == second {
		return u.buckets[index].bytes, true
	}
	return 0, false
}

func (u *prefixUsage) usageSince(cutoff int64) (uint64, int) {
	start := sort.Search(len(u.buckets), func(i int) bool {
		return u.buckets[i].second > cutoff
	})
	if start == len(u.buckets) {
		return 0, start
	}
	before := uint64(0)
	if start > 0 {
		before = u.buckets[start-1].cumulative
	}
	return u.buckets[len(u.buckets)-1].cumulative - before, start
}

func (u *prefixUsage) retryAfter(now int64, window quotaWindow) (uint64, time.Duration, bool) {
	durationSeconds := int64(window.duration / time.Second)
	used, start := u.usageSince(now - durationSeconds)
	if used < window.limit {
		return used, 0, false
	}

	before := uint64(0)
	if start > 0 {
		before = u.buckets[start-1].cumulative
	}
	needToExpire := used - window.limit + 1
	target := saturatingAdd(before, needToExpire)
	index := sort.Search(len(u.buckets)-start, func(i int) bool {
		return u.buckets[start+i].cumulative >= target
	}) + start
	if index >= len(u.buckets) {
		return used, time.Second, true
	}

	retrySeconds := u.buckets[index].second + durationSeconds - now
	if retrySeconds < 1 {
		retrySeconds = 1
	}
	return used, time.Duration(retrySeconds) * time.Second, true
}

func (u *prefixUsage) prune(cutoff int64) []int64 {
	end := sort.Search(len(u.buckets), func(i int) bool {
		return u.buckets[i].second > cutoff
	})
	if end == 0 {
		return nil
	}
	removed := make([]int64, end)
	for i := range end {
		removed[i] = u.buckets[i].second
	}
	copy(u.buckets, u.buckets[end:])
	u.buckets = u.buckets[:len(u.buckets)-end]
	u.rebuildCumulative(0)
	return removed
}

func saturatingAdd(left, right uint64) uint64 {
	if math.MaxUint64-left < right {
		return math.MaxUint64
	}
	return left + right
}

// Keep keys structured in memory: streaming writes to an existing bucket
// need no allocation. Only the persistence boundary uses the v1 wire key.
type bucketKey struct {
	prefix string
	second int64
}

func (k bucketKey) encode() []byte { return encodeKey(k.prefix, k.second) }

// A usage key and all its per-second dirty/deleted keys live on one shard.
// Request accounting never takes a manager-wide lock.
type usageShard struct {
	mu        sync.Mutex
	usage     map[string]*prefixUsage
	dirty     map[bucketKey]uint64
	deletions map[bucketKey]struct{}
	_         [32]byte // separate neighboring mutexes on 64-bit platforms
}

// usageManager owns one state_path. Memory is authoritative: dirty values are
// full bucket totals, not deltas. flushMu serializes flushes with rotation.
// Take at most one shard lock at a time, never across I/O. mu protects config
// and scheduling only. strikeMu orders strike/ban changes through their bbolt
// writes and the final rotation swap. dbMu is innermost after startup.
type usageManager struct {
	shards        [32]usageShard
	seed          maphash.Seed
	flushMu       sync.Mutex
	strikeMu      sync.Mutex
	strikeVersion uint64
	strikes       map[string]strikeRecord
	bans          map[string]banRecord
	banSnap       atomic.Pointer[map[string]banRecord]
	lastNow       atomic.Int64
	now           func() time.Time

	mu           sync.Mutex
	retention    time.Duration
	rotation     rotationPolicy
	nextRotation time.Time

	path        string
	dbMu        sync.Mutex
	db          *bolt.DB
	persistent  atomic.Bool
	loaded      atomic.Bool
	lastRotated atomic.Int64

	logger               *zap.Logger
	lastPersistenceError atomic.Int64
	stop                 chan struct{}
	done                 chan struct{}
	loadDone             chan struct{}

	// beforeSwap is a test hook invoked after the rotation snapshot is written
	// and before the live database is replaced.
	beforeSwap func()
}

func newUsageManager(path string, retention time.Duration, rotation rotationPolicy, logger *zap.Logger) *usageManager {
	manager := buildUsageManager(path, retention, rotation, logger)
	if err := manager.open(); err != nil {
		logger.Error(
			"bandwidth quota persistence unavailable; using fresh in-memory state",
			zap.String("path", path),
			zap.Error(err),
		)
	}
	manager.start()
	return manager
}

func buildUsageManager(path string, retention time.Duration, rotation rotationPolicy, logger *zap.Logger) *usageManager {
	if retention < minimumRetention {
		retention = minimumRetention
	}
	now := time.Now()
	manager := &usageManager{
		seed:      maphash.MakeSeed(),
		strikes:   make(map[string]strikeRecord),
		bans:      make(map[string]banRecord),
		retention: retention,
		now:       time.Now,
		rotation:  rotation,
		path:      path,
		logger:    logger,
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
		loadDone:  make(chan struct{}),
	}
	manager.lastNow.Store(now.Unix())
	for i := range manager.shards {
		s := &manager.shards[i]
		s.usage = make(map[string]*prefixUsage)
		s.dirty = make(map[bucketKey]uint64)
		s.deletions = make(map[bucketKey]struct{})
	}
	manager.scheduleRotationLocked(now, time.Time{})
	return manager
}

// open makes persistence available without reading history. It is cheap
// regardless of database size; loadHistory does the expensive work.
func (m *usageManager) open() error {
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	m.dbMu.Lock()
	defer m.dbMu.Unlock()
	if err := m.openLocked(); err != nil {
		return err
	}
	if err := m.loadStrikesAndBansLocked(); err != nil {
		m.logger.Warn("bandwidth quota strikes/bans unreadable", zap.Error(err))
	}
	lastRotation, err := readLastRotation(m.db)
	if err != nil {
		m.logger.Warn("bandwidth quota rotation metadata unreadable", zap.Error(err))
	}
	if !lastRotation.IsZero() {
		m.lastRotated.Store(lastRotation.Unix())
		m.mu.Lock()
		m.scheduleRotationLocked(time.Now(), lastRotation)
		m.mu.Unlock()
	}
	return nil
}

func (m *usageManager) openLocked() error {
	db, err := bolt.Open(m.path, 0o600, &bolt.Options{Timeout: persistenceTimeout})
	if err != nil {
		return fmt.Errorf("open state database: %w", err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(usageBucketName); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(metaBucketName); err != nil {
			return err
		}
		if _, err := tx.CreateBucketIfNotExists(strikesBucketName); err != nil {
			return err
		}
		_, err := tx.CreateBucketIfNotExists(bansBucketName)
		return err
	}); err != nil {
		_ = db.Close()
		return fmt.Errorf("initialize state database: %w", err)
	}
	m.db = db
	m.persistent.Store(true)
	return nil
}

func (m *usageManager) start() {
	go m.run()
	if m.currentDB() == nil {
		m.loaded.Store(true)
		close(m.loadDone)
		return
	}
	go m.loadHistory()
}

// waitLoaded blocks until persisted history has been merged (or loading was
// abandoned) and reports whether that happened before the timeout.
func (m *usageManager) waitLoaded(timeout time.Duration) bool {
	select {
	case <-m.loadDone:
		return true
	case <-time.After(timeout):
		return false
	}
}

func (m *usageManager) currentDB() *bolt.DB {
	m.dbMu.Lock()
	defer m.dbMu.Unlock()
	return m.db
}

func (m *usageManager) viewDB(fn func(*bolt.Tx) error) error {
	db := m.currentDB()
	if db == nil {
		return errNoDatabase
	}
	return db.View(fn)
}

func (m *usageManager) updateDB(fn func(*bolt.Tx) error) error {
	m.dbMu.Lock()
	defer m.dbMu.Unlock()
	if m.db == nil {
		return errNoDatabase
	}
	return m.db.Update(fn)
}

func (m *usageManager) disablePersistence(err error) {
	m.dbMu.Lock()
	if m.db != nil {
		_ = m.db.Close()
		m.db = nil
	}
	m.persistent.Store(false)
	m.dbMu.Unlock()
	// Clear pending persistence bookkeeping so non-persistent operation stays bounded.
	for i := range m.shards {
		s := &m.shards[i]
		s.mu.Lock()
		clear(s.dirty)
		clear(s.deletions)
		s.mu.Unlock()
	}
	m.logger.Error(
		"bandwidth quota persistence disabled; continuing with in-memory state",
		zap.String("path", m.path),
		zap.Error(err),
	)
}

type clampedRecord struct {
	prefix string
	second int64
}

type historyScan struct {
	usage   map[string]*prefixUsage
	clamped []clampedRecord
	records int
	expired int
}

// loadHistory reads persisted usage in the background and merges it into the
// live state. Until it completes, enforcement only sees traffic observed since
// startup (fail-open on history).
func (m *usageManager) loadHistory() {
	defer close(m.loadDone)
	started := time.Now()
	scan, err := m.scanHistory()
	if err != nil {
		if errors.Is(err, errLoadAborted) {
			m.logger.Info("bandwidth quota history load aborted by shutdown", zap.String("path", m.path))
			return
		}
		m.disablePersistence(fmt.Errorf("load state database: %w", err))
		m.loaded.Store(true)
		return
	}
	m.mergeHistory(scan)
	m.loaded.Store(true)
	m.logger.Info(
		"bandwidth quota state loaded",
		zap.String("path", m.path),
		zap.Int("prefixes", len(scan.usage)),
		zap.Int("records", scan.records),
		zap.Int("expired_records", scan.expired),
		zap.Duration("elapsed", time.Since(started)),
	)
}

func (m *usageManager) scanHistory() (*historyScan, error) {
	m.mu.Lock()
	now := m.currentSecond()
	cutoff := now - int64(m.retention/time.Second)
	m.mu.Unlock()

	scan := &historyScan{usage: make(map[string]*prefixUsage)}
	var last []byte
	var currentPrefix string
	for {
		select {
		case <-m.stop:
			return nil, errLoadAborted
		default:
		}
		var expired [][]byte
		finished := false
		err := m.viewDB(func(tx *bolt.Tx) error {
			bucket := tx.Bucket(usageBucketName)
			if bucket == nil {
				return errors.New("usage bucket is missing")
			}
			cursor := bucket.Cursor()
			var key, value []byte
			if last == nil {
				key, value = cursor.First()
			} else {
				key, value = cursor.Seek(last)
				if bytes.Equal(key, last) {
					key, value = cursor.Next()
				}
			}
			count := 0
			for ; key != nil; key, value = cursor.Next() {
				prefix, second, err := decodeKey(key)
				if err != nil {
					return err
				}
				if len(value) != 8 {
					return fmt.Errorf("invalid usage value for %q", prefix)
				}
				scan.records++
				switch {
				case second <= cutoff:
					expired = append(expired, bytes.Clone(key))
					scan.expired++
				default:
					// Flushes are suspended until loading completes, so this
					// process cannot have written any record yet; every entry
					// belongs to a previous process and merges cleanly.
					if second > now {
						expired = append(expired, bytes.Clone(key))
						second = now
						scan.clamped = append(scan.clamped, clampedRecord{prefix: prefix, second: second})
					}
					state := scan.usage[prefix]
					if state == nil {
						if previous := scan.usage[currentPrefix]; previous != nil && currentPrefix != prefix {
							previous.buckets = slices.Clip(previous.buckets)
						}
						currentPrefix = prefix
						state = new(prefixUsage)
						scan.usage[prefix] = state
					}
					state.add(second, binary.BigEndian.Uint64(value))
				}
				count++
				if count >= loadChunkSize {
					last = bytes.Clone(key)
					return nil
				}
			}
			finished = true
			return nil
		})
		if err != nil {
			return nil, err
		}
		if len(expired) > 0 {
			if err := m.deleteKeys(expired); err != nil {
				m.logPersistenceError(err)
			}
		}
		if finished {
			break
		}
	}
	if previous := scan.usage[currentPrefix]; previous != nil {
		previous.buckets = slices.Clip(previous.buckets)
	}
	return scan, nil
}

func (m *usageManager) mergeHistory(scan *historyScan) {
	for prefix, loaded := range scan.usage {
		s := m.shard(prefix)
		s.mu.Lock()
		if live := s.usage[prefix]; live != nil {
			for _, bucket := range live.buckets {
				total := loaded.add(bucket.second, bucket.bytes)
				s.markDirty(prefix, bucket.second, total)
			}
		}
		s.usage[prefix] = loaded
		s.mu.Unlock()
	}
	for _, clamped := range scan.clamped {
		s := m.shard(clamped.prefix)
		s.mu.Lock()
		if state := s.usage[clamped.prefix]; state != nil {
			if total, ok := state.bucketTotal(clamped.second); ok {
				s.markDirty(clamped.prefix, clamped.second, total)
			}
		}
		s.mu.Unlock()
	}
}

func (m *usageManager) deleteKeys(keys [][]byte) error {
	for start := 0; start < len(keys); start += deleteBatchSize {
		batch := keys[start:min(start+deleteBatchSize, len(keys))]
		err := m.updateDB(func(tx *bolt.Tx) error {
			bucket := tx.Bucket(usageBucketName)
			if bucket == nil {
				return errors.New("usage bucket is missing")
			}
			for _, key := range batch {
				if err := bucket.Delete(key); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// Clamp wall-clock regressions across shards, writing only once per second.
func (m *usageManager) currentSecond() int64 {
	now := m.now().Unix()
	for {
		last := m.lastNow.Load()
		if now <= last {
			return last
		}
		if m.lastNow.CompareAndSwap(last, now) {
			return now
		}
	}
}

func (m *usageManager) shard(prefix string) *usageShard {
	return &m.shards[maphash.String(m.seed, prefix)%uint64(len(m.shards))]
}

func (s *usageShard) markDirty(prefix string, second int64, total uint64) {
	key := bucketKey{prefix, second}
	s.dirty[key] = total
	delete(s.deletions, key)
}

func (m *usageManager) record(prefix string, amount uint64) {
	if amount == 0 {
		return
	}
	s := m.shard(prefix)
	s.mu.Lock()
	defer s.mu.Unlock()
	second := m.currentSecond()
	state := s.usage[prefix]
	if state == nil {
		state = new(prefixUsage)
		s.usage[prefix] = state
	}
	total := state.add(second, amount)
	if m.persistent.Load() {
		s.markDirty(prefix, second, total)
	}
}

func (m *usageManager) check(prefix string, windows []quotaWindow) []violation {
	s := m.shard(prefix)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := m.currentSecond()
	state := s.usage[prefix]
	if state == nil {
		return nil
	}
	var violations []violation
	for _, window := range windows {
		used, retry, exceeded := state.retryAfter(now, window)
		if exceeded {
			violations = append(violations, violation{window: window, used: used, retry: retry})
		}
	}
	return violations
}

// usageRatios returns the maximum utilization ratio (`used / limit`) across
// windows together with per-window ratios keyed by window duration. For an
// active non-exempt policy with no recorded bytes yet, ratios are explicitly 0.0.
func (m *usageManager) usageRatios(prefix string, windows []quotaWindow) (float64, map[time.Duration]float64) {
	if len(windows) == 0 {
		return 0, nil
	}
	ratios := make(map[time.Duration]float64, len(windows))
	s := m.shard(prefix)
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.usage[prefix]
	if state == nil {
		for _, window := range windows {
			if window.limit > 0 {
				ratios[window.duration] = 0
			}
		}
		return 0, ratios
	}
	nowSec := m.currentSecond()
	var maxRatio float64
	for _, window := range windows {
		if window.limit == 0 {
			continue
		}
		durationSeconds := int64(window.duration / time.Second)
		used, _ := state.usageSince(nowSec - durationSeconds)
		ratio := float64(used) / float64(window.limit)
		ratios[window.duration] = ratio
		if ratio > maxRatio {
			maxRatio = ratio
		}
	}
	return maxRatio, ratios
}

func (m *usageManager) run() {
	defer close(m.done)
	flushTicker := time.NewTicker(flushInterval)
	pruneTicker := time.NewTicker(pruneInterval)
	defer flushTicker.Stop()
	defer pruneTicker.Stop()
	for {
		select {
		case <-flushTicker.C:
			// Suspend persistence until history is loaded so the loader never
			// races a flush of this process's own live traffic.
			if !m.loaded.Load() {
				continue
			}
			m.flush()
			if m.rotationDue(time.Now()) {
				m.rotate()
			}
		case <-pruneTicker.C:
			m.prune()
		case <-m.stop:
			return
		}
	}
}

func (m *usageManager) flush() {
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	if !m.persistent.Load() {
		return
	}
	type batch struct {
		shard     *usageShard
		dirty     map[bucketKey]uint64
		deletions map[bucketKey]struct{}
	}
	var batches []batch
	for i := range m.shards {
		s := &m.shards[i]
		s.mu.Lock()
		if len(s.dirty)+len(s.deletions) > 0 {
			batches = append(batches, batch{s, maps.Clone(s.dirty), maps.Clone(s.deletions)})
		}
		s.mu.Unlock()
	}
	if len(batches) == 0 {
		return
	}
	err := m.updateDB(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(usageBucketName)
		if bucket == nil {
			return errors.New("usage bucket is missing")
		}
		for _, b := range batches {
			for key := range b.deletions {
				if err := bucket.Delete(key.encode()); err != nil {
					return err
				}
			}
			for key, value := range b.dirty {
				encoded := binary.BigEndian.AppendUint64(nil, value)
				if err := bucket.Put(key.encode(), encoded); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		if !errors.Is(err, errNoDatabase) {
			m.logPersistenceError(err)
		}
		return
	}
	// Only acknowledge totals that haven't changed while bbolt was writing.
	for _, b := range batches {
		s := b.shard
		s.mu.Lock()
		for key, value := range b.dirty {
			if s.dirty[key] == value {
				delete(s.dirty, key)
			}
		}
		for key := range b.deletions {
			delete(s.deletions, key)
		}
		s.mu.Unlock()
	}
}

func (m *usageManager) logPersistenceError(err error) {
	now := time.Now().Unix()
	last := m.lastPersistenceError.Load()
	if now-last < 60 || !m.lastPersistenceError.CompareAndSwap(last, now) {
		return
	}
	m.logger.Error("failed to persist bandwidth quota state", zap.Error(err))
}

func (m *usageManager) prune() {
	m.mu.Lock()
	nowTime := m.now()
	cutoff := m.currentSecond() - int64(m.retention/time.Second)
	m.mu.Unlock()
	persistent := m.persistent.Load()
	for i := range m.shards {
		s := &m.shards[i]
		s.mu.Lock()
		for prefix, state := range s.usage {
			for _, second := range state.prune(cutoff) {
				key := bucketKey{prefix, second}
				delete(s.dirty, key)
				if persistent {
					s.deletions[key] = struct{}{}
				}
			}
			if len(state.buckets) == 0 {
				delete(s.usage, prefix)
			}
		}
		s.mu.Unlock()
	}
	m.pruneExpiredBans(nowTime)
}

// flushDeltas merges in-memory live traffic deltas onto existing persisted buckets
// when shutdown aborts before asynchronous history loading completed (preventing
// partial live totals from overwriting unmerged persisted history).
func (m *usageManager) flushDeltas() {
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	if !m.persistent.Load() {
		return
	}
	type deltaEntry struct {
		key   []byte
		delta uint64
	}
	var entries []deltaEntry
	for i := range m.shards {
		s := &m.shards[i]
		s.mu.Lock()
		for key, delta := range s.dirty {
			if delta > 0 {
				entries = append(entries, deltaEntry{key: encodeKey(key.prefix, key.second), delta: delta})
			}
		}
		s.mu.Unlock()
	}
	if len(entries) == 0 {
		return
	}
	err := m.updateDB(func(tx *bolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists(usageBucketName)
		if err != nil {
			return err
		}
		var encoded [8]byte
		for _, item := range entries {
			existing := uint64(0)
			if raw := bucket.Get(item.key); len(raw) == 8 {
				existing = binary.BigEndian.Uint64(raw)
			}
			binary.BigEndian.PutUint64(encoded[:], saturatingAdd(existing, item.delta))
			if err := bucket.Put(item.key, encoded[:]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, errNoDatabase) {
		m.logPersistenceError(err)
	}
}

// Destruct is called once when the last App releases the pooled database.
func (m *usageManager) Destruct() error {
	m.close()
	return nil
}

func (m *usageManager) close() {
	close(m.stop)
	<-m.done
	<-m.loadDone
	m.prune()
	if m.loaded.Load() {
		m.flush()
	} else {
		m.flushDeltas()
	}
	m.dbMu.Lock()
	defer m.dbMu.Unlock()
	if m.db != nil {
		if err := m.db.Close(); err != nil {
			m.logger.Error("failed to close bandwidth quota state", zap.Error(err))
		}
		m.db = nil
	}
	m.persistent.Store(false)
}

// usageStatus is a point-in-time view of persistence health for metrics.
type usageStatus struct {
	persistent   bool
	loaded       bool
	fileBytes    int64
	lastRotation time.Time
}

func (m *usageManager) status() usageStatus {
	status := usageStatus{persistent: m.persistent.Load(), loaded: m.loaded.Load()}
	if info, err := os.Stat(m.path); err == nil {
		status.fileBytes = info.Size()
	}
	if last := m.lastRotated.Load(); last != 0 {
		status.lastRotation = time.Unix(last, 0)
	}
	return status
}

func encodeKey(prefix string, second int64) []byte {
	key := make([]byte, len(prefix)+1+8)
	copy(key, prefix)
	binary.BigEndian.PutUint64(key[len(prefix)+1:], uint64(second))
	return key
}

func decodeKey(key []byte) (string, int64, error) {
	if len(key) < 10 || key[len(key)-9] != 0 {
		return "", 0, errors.New("invalid usage key")
	}
	prefix := string(key[:len(key)-9])
	second := int64(binary.BigEndian.Uint64(key[len(key)-8:]))
	return prefix, second, nil
}
