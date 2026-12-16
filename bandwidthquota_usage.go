package argus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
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
	// mergeChunkSize bounds how many loaded prefixes are merged into the live
	// state per lock acquisition.
	mergeChunkSize = 4096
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

// usageManager owns the in-memory quota state for one state_path and its
// persistence. The in-memory state is authoritative: dirty entries carry the
// full bucket total, so the database converges to memory on every flush, and
// rotation rewrites the database from memory.
type usageManager struct {
	mu        sync.Mutex
	usage     map[string]*prefixUsage
	dirty     map[string]uint64
	deletions map[string]struct{}
	strikes   map[string]strikeRecord
	bans      map[string]banRecord
	retention time.Duration
	lastNow   int64
	now       func() time.Time

	rotation     rotationPolicy
	nextRotation time.Time

	path        string
	dbMu        sync.Mutex
	db          *bolt.DB
	persistent  atomic.Bool
	loaded      atomic.Bool
	lastRotated atomic.Int64

	logger               *zap.Logger
	lastPersistenceError time.Time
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
		usage:     make(map[string]*prefixUsage),
		dirty:     make(map[string]uint64),
		deletions: make(map[string]struct{}),
		strikes:   make(map[string]strikeRecord),
		bans:      make(map[string]banRecord),
		retention: retention,
		lastNow:   now.Unix(),
		now:       time.Now,
		rotation:  rotation,
		path:      path,
		logger:    logger,
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
		loadDone:  make(chan struct{}),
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
	defer m.dbMu.Unlock()
	if m.db != nil {
		_ = m.db.Close()
		m.db = nil
	}
	m.persistent.Store(false)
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
	now := m.currentSecondLocked()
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
	prefixes := make([]string, 0, len(scan.usage))
	for prefix := range scan.usage {
		prefixes = append(prefixes, prefix)
	}
	for start := 0; start < len(prefixes); start += mergeChunkSize {
		end := min(start+mergeChunkSize, len(prefixes))
		m.mu.Lock()
		for _, prefix := range prefixes[start:end] {
			loaded := scan.usage[prefix]
			if live := m.usage[prefix]; live != nil {
				for _, bucket := range live.buckets {
					total := loaded.add(bucket.second, bucket.bytes)
					m.dirty[string(encodeKey(prefix, bucket.second))] = total
				}
			}
			m.usage[prefix] = loaded
		}
		m.mu.Unlock()
	}
	if len(scan.clamped) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, clamped := range scan.clamped {
		state := m.usage[clamped.prefix]
		if state == nil {
			continue
		}
		if total, ok := state.bucketTotal(clamped.second); ok {
			key := string(encodeKey(clamped.prefix, clamped.second))
			m.dirty[key] = total
			delete(m.deletions, key)
		}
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

func (m *usageManager) currentSecondLocked() int64 {
	now := m.now().Unix()
	if now < m.lastNow {
		return m.lastNow
	}
	m.lastNow = now
	return now
}

func (m *usageManager) record(prefix string, amount uint64) {
	if amount == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	second := m.currentSecondLocked()
	state := m.usage[prefix]
	if state == nil {
		state = new(prefixUsage)
		m.usage[prefix] = state
	}
	bucketTotal := state.add(second, amount)
	key := string(encodeKey(prefix, second))
	m.dirty[key] = bucketTotal
	delete(m.deletions, key)
}

func (m *usageManager) check(prefix string, windows []quotaWindow) []violation {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.currentSecondLocked()
	state := m.usage[prefix]
	if state == nil {
		return nil
	}
	violations := make([]violation, 0, len(windows))
	for _, window := range windows {
		used, retry, exceeded := state.retryAfter(now, window)
		if exceeded {
			violations = append(violations, violation{window: window, used: used, retry: retry})
		}
	}
	return violations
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
	m.mu.Lock()
	dirty := make(map[string]uint64, len(m.dirty))
	for key, value := range m.dirty {
		dirty[key] = value
	}
	deletions := make(map[string]struct{}, len(m.deletions))
	for key := range m.deletions {
		deletions[key] = struct{}{}
	}
	m.mu.Unlock()
	if len(dirty) == 0 && len(deletions) == 0 {
		return
	}

	err := m.updateDB(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(usageBucketName)
		if bucket == nil {
			return errors.New("usage bucket is missing")
		}
		for key := range deletions {
			if err := bucket.Delete([]byte(key)); err != nil {
				return err
			}
		}
		for key, value := range dirty {
			encoded := make([]byte, 8)
			binary.BigEndian.PutUint64(encoded, value)
			if err := bucket.Put([]byte(key), encoded); err != nil {
				return err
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

	m.mu.Lock()
	for key, value := range dirty {
		if current, exists := m.dirty[key]; exists && current == value {
			delete(m.dirty, key)
		}
	}
	for key := range deletions {
		if _, stillDeleted := m.deletions[key]; stillDeleted {
			delete(m.deletions, key)
		}
	}
	m.mu.Unlock()
}

func (m *usageManager) logPersistenceError(err error) {
	now := time.Now()
	if now.Sub(m.lastPersistenceError) < time.Minute {
		return
	}
	m.lastPersistenceError = now
	m.logger.Error("failed to persist bandwidth quota state", zap.Error(err))
}

func (m *usageManager) prune() {
	m.mu.Lock()
	nowTime := m.now()
	now := m.currentSecondLocked()
	cutoff := now - int64(m.retention/time.Second)
	for prefix, state := range m.usage {
		for _, second := range state.prune(cutoff) {
			key := string(encodeKey(prefix, second))
			delete(m.dirty, key)
			m.deletions[key] = struct{}{}
		}
		if len(state.buckets) == 0 {
			delete(m.usage, prefix)
		}
	}
	expiredBans := m.pruneExpiredBansLocked(nowTime)
	m.mu.Unlock()
	for _, key := range expiredBans {
		m.deleteBanKey(key)
	}
}

func (m *usageManager) close() {
	close(m.stop)
	<-m.done
	<-m.loadDone
	m.prune()
	m.flush()
	m.dbMu.Lock()
	defer m.dbMu.Unlock()
	if m.db != nil {
		if err := m.db.Close(); err != nil {
			m.logger.Error("failed to close bandwidth quota state", zap.Error(err))
		}
		m.db = nil
	}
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

var managerRegistry = struct {
	sync.Mutex
	managers map[string]*managerReference
}{managers: make(map[string]*managerReference)}

type managerReference struct {
	manager *usageManager
	refs    int
}

func acquireManager(path string, retention time.Duration, rotation rotationPolicy, logger *zap.Logger) *usageManager {
	managerRegistry.Lock()
	defer managerRegistry.Unlock()
	if reference := managerRegistry.managers[path]; reference != nil {
		reference.refs++
		reference.manager.mu.Lock()
		if retention > reference.manager.retention {
			reference.manager.retention = retention
		}
		reference.manager.mu.Unlock()
		reference.manager.setRotation(rotation)
		return reference.manager
	}
	manager := newUsageManager(path, retention, rotation, logger)
	managerRegistry.managers[path] = &managerReference{manager: manager, refs: 1}
	return manager
}

func releaseManager(path string, manager *usageManager) {
	managerRegistry.Lock()
	defer managerRegistry.Unlock()
	reference := managerRegistry.managers[path]
	if reference == nil || reference.manager != manager {
		return
	}
	reference.refs--
	if reference.refs == 0 {
		manager.close()
		delete(managerRegistry.managers, path)
	}
}

// lookupManagerStatus reports the status of the manager currently serving a
// state path; metrics resolve the manager at scrape time so they survive
// config reloads.
func lookupManagerStatus(path string) (usageStatus, bool) {
	managerRegistry.Lock()
	reference := managerRegistry.managers[path]
	managerRegistry.Unlock()
	if reference == nil {
		return usageStatus{}, false
	}
	return reference.manager.status(), true
}
