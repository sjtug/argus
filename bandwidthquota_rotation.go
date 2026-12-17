package argus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"go.uber.org/zap"
)

const (
	defaultRotationInterval = 24 * time.Hour
	minimumRotationInterval = time.Minute
	defaultBackupKeep       = 7
	backupTimeLayout        = "20060102T150405Z"
	// Bound the number of prefixes copied into each snapshot transaction.
	snapshotChunkPrefixes = 1024
)

var errRotationAborted = errors.New("bandwidth quota rotation aborted")

type rotationStrategy string

const (
	rotationDisabled rotationStrategy = ""
	rotationBackup   rotationStrategy = "backup"
	rotationDelete   rotationStrategy = "delete"
)

// rotationPolicy describes how the state database is periodically rewritten.
//
// Rotation writes a fresh, densely packed database from the authoritative
// in-memory state, so it bounds on-disk size (bbolt never shrinks a file) and
// drops fragmentation. The backup strategy additionally archives the new
// snapshot before it replaces the live database; the delete strategy keeps no
// copies.
type rotationPolicy struct {
	strategy    rotationStrategy
	interval    time.Duration
	directory   string
	keep        int
	compression compressionSpec
}

func (p rotationPolicy) enabled() bool {
	return p.strategy != rotationDisabled
}

func (p rotationPolicy) String() string {
	if !p.enabled() {
		return "disabled"
	}
	if p.strategy == rotationBackup {
		return fmt.Sprintf("%s every %s into %s (keep %d, %s)", p.strategy, p.interval, p.directory, p.keep, p.compression.String())
	}
	return fmt.Sprintf("%s every %s", p.strategy, p.interval)
}

func (m *usageManager) scheduleRotationLocked(now, lastRotation time.Time) {
	if !m.rotation.enabled() {
		m.nextRotation = time.Time{}
		return
	}
	if lastRotation.IsZero() {
		lastRotation = now
	}
	next := lastRotation.Add(m.rotation.interval)
	if next.Before(now) {
		next = now
	}
	m.nextRotation = next
}

func (m *usageManager) lastRotation() time.Time {
	if last := m.lastRotated.Load(); last != 0 {
		return time.Unix(last, 0)
	}
	return time.Time{}
}

// setRotation replaces the rotation policy; the most recently provisioned
// handler sharing a state path wins.
func (m *usageManager) setRotation(policy rotationPolicy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rotation == policy {
		return
	}
	m.logger.Info(
		"bandwidth quota rotation policy updated",
		zap.String("path", m.path),
		zap.Stringer("previous", m.rotation),
		zap.Stringer("current", policy),
	)
	m.rotation = policy
	m.scheduleRotationLocked(time.Now(), m.lastRotation())
}

func (m *usageManager) rotationDue(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rotation.enabled() && !m.nextRotation.IsZero() && !now.Before(m.nextRotation)
}

func (m *usageManager) rescheduleRotation(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scheduleRotationLocked(now, now)
}

func (m *usageManager) rotate() {
	m.rotateAt(time.Now())
}

// rotateAt excludes flushes so usage recorded while writing the snapshot
// remains dirty and will be flushed into the replacement database.
func (m *usageManager) rotateAt(now time.Time) {
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	if !m.loaded.Load() {
		return // History is still loading; try again on the next tick.
	}
	if m.currentDB() == nil {
		m.mu.Lock()
		m.nextRotation = time.Time{}
		m.mu.Unlock()
		return
	}
	m.mu.Lock()
	policy := m.rotation
	m.mu.Unlock()

	started := time.Now()
	tmpPath := m.path + ".rotate.tmp"
	_ = os.Remove(tmpPath)
	m.strikeMu.Lock()
	version := m.strikeVersion
	m.strikeMu.Unlock()
	records, prefixes, err := m.writeSnapshot(tmpPath, now)
	if err != nil {
		_ = os.Remove(tmpPath)
		if errors.Is(err, errRotationAborted) {
			return
		}
		m.logger.Error("bandwidth quota rotation failed", zap.String("path", m.path), zap.Error(err))
		m.rescheduleRotation(now)
		return
	}

	archive := ""
	if policy.strategy == rotationBackup {
		archive, err = m.archiveSnapshot(tmpPath, now, policy)
		if err != nil {
			m.logger.Error("bandwidth quota backup failed; rotating without an archive", zap.String("path", m.path), zap.Error(err))
		}
	}

	if m.beforeSwap != nil {
		m.beforeSwap()
	}
	previousBytes := fileSize(m.path)
	if err := m.installSnapshot(tmpPath, version, now); err != nil {
		_ = os.Remove(tmpPath)
		m.logger.Error("bandwidth quota rotation could not replace the state database", zap.String("path", m.path), zap.Error(err))
		m.rescheduleRotation(now)
		return
	}
	m.lastRotated.Store(now.Unix())
	m.rescheduleRotation(now)

	pruned := 0
	if policy.strategy == rotationBackup {
		pruned, err = m.pruneBackups(policy)
		if err != nil {
			m.logger.Warn("bandwidth quota backup pruning incomplete", zap.String("directory", policy.directory), zap.Error(err))
		}
	}
	fields := []zap.Field{
		zap.String("path", m.path),
		zap.String("strategy", string(policy.strategy)),
		zap.Int("prefixes", prefixes),
		zap.Int("records", records),
		zap.Int64("previous_bytes", previousBytes),
		zap.Int64("bytes", fileSize(m.path)),
		zap.Duration("elapsed", time.Since(started)),
	}
	if archive != "" {
		fields = append(fields, zap.String("backup", archive), zap.Int64("backup_bytes", fileSize(archive)), zap.Int("backups_pruned", pruned))
	}
	m.logger.Info("bandwidth quota state rotated", fields...)
}

// writeSnapshot writes every retained bucket into a new database at path.
// Keys are inserted in sorted order with full pages, so the result is as
// compact as bbolt allows.
func (m *usageManager) writeSnapshot(path string, rotatedAt time.Time) (records, prefixes int, err error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: persistenceTimeout, NoSync: true})
	if err != nil {
		return 0, 0, fmt.Errorf("create snapshot database: %w", err)
	}
	defer func() {
		if db != nil {
			_ = db.Close()
		}
	}()

	var keys []string
	for i := range m.shards {
		s := &m.shards[i]
		s.mu.Lock()
		for prefix := range s.usage {
			keys = append(keys, prefix)
		}
		s.mu.Unlock()
	}
	sort.Strings(keys)
	prefixes = len(keys)

	err = db.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(usageBucketName); err != nil {
			return err
		}
		meta, err := tx.CreateBucketIfNotExists(metaBucketName)
		if err != nil {
			return err
		}
		return writeLastRotation(meta, rotatedAt)
	})
	if err != nil {
		return 0, 0, fmt.Errorf("initialize snapshot database: %w", err)
	}

	for start := 0; start < len(keys); start += snapshotChunkPrefixes {
		select {
		case <-m.stop:
			return 0, 0, errRotationAborted
		default:
		}
		chunk := keys[start:min(start+snapshotChunkPrefixes, len(keys))]
		copies := make([][]usageBucket, len(chunk))
		for i, prefix := range chunk {
			s := m.shard(prefix)
			s.mu.Lock()
			if state := s.usage[prefix]; state != nil {
				copies[i] = slices.Clone(state.buckets)
			}
			s.mu.Unlock()
		}

		written := 0
		err = db.Update(func(tx *bolt.Tx) error {
			bucket := tx.Bucket(usageBucketName)
			if bucket == nil {
				return errors.New("usage bucket is missing")
			}
			bucket.FillPercent = 1.0
			for i, prefix := range chunk {
				for _, entry := range copies[i] {
					value := make([]byte, 8)
					binary.BigEndian.PutUint64(value, entry.bytes)
					if err := bucket.Put(encodeKey(prefix, entry.second), value); err != nil {
						return err
					}
					written++
				}
			}
			return nil
		})
		if err != nil {
			return 0, 0, fmt.Errorf("write snapshot database: %w", err)
		}
		records += written
	}

	m.strikeMu.Lock()
	err = m.snapshotStrikesAndBansLocked(db, rotatedAt)
	m.strikeMu.Unlock()
	if err != nil {
		return 0, 0, fmt.Errorf("snapshot strikes and bans: %w", err)
	}

	if err = db.Sync(); err != nil {
		return 0, 0, fmt.Errorf("sync snapshot database: %w", err)
	}
	closeErr := db.Close()
	db = nil
	if closeErr != nil {
		return 0, 0, fmt.Errorf("close snapshot database: %w", closeErr)
	}
	return records, prefixes, nil
}

// Unlike usage, strikes/bans are persisted immediately. If one changed while
// writing or archiving the snapshot, refresh the two small tables before the
// swap. Do not block strike writers for the duration of the usage copy/backup.
func (m *usageManager) installSnapshot(path string, version uint64, now time.Time) error {
	m.strikeMu.Lock()
	defer m.strikeMu.Unlock()
	if version != m.strikeVersion {
		db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: persistenceTimeout})
		if err != nil {
			return err
		}
		err = m.snapshotStrikesAndBansLocked(db, now)
		if err := errors.Join(err, db.Close()); err != nil {
			return err
		}
	}
	return m.swapDatabase(path)
}

// swapDatabase atomically replaces the live database file with the snapshot
// and reopens it. On failure it tries to keep the previous database open.
func (m *usageManager) swapDatabase(tmpPath string) error {
	m.dbMu.Lock()
	defer m.dbMu.Unlock()
	if m.db == nil {
		return errNoDatabase
	}
	if err := m.db.Close(); err != nil {
		m.db = nil
		m.persistent.Store(false)
		return fmt.Errorf("close state database: %w", err)
	}
	m.db = nil
	if err := os.Rename(tmpPath, m.path); err != nil {
		reopenErr := m.openLocked()
		if reopenErr != nil {
			m.persistent.Store(false)
		}
		return errors.Join(fmt.Errorf("replace state database: %w", err), reopenErr)
	}
	syncDirectory(filepath.Dir(m.path))
	if err := m.openLocked(); err != nil {
		m.persistent.Store(false)
		return fmt.Errorf("reopen rotated state database: %w", err)
	}
	return nil
}

func backupFileName(base string, rotatedAt time.Time, compression compressionSpec) string {
	return base + "." + rotatedAt.UTC().Format(backupTimeLayout) + compression.extension()
}

// archiveSnapshot copies the finished snapshot into the backup directory,
// optionally compressed, using write-to-partial-then-rename so a crash
// never leaves a truncated file under the final name.
func (m *usageManager) archiveSnapshot(source string, rotatedAt time.Time, policy rotationPolicy) (string, error) {
	if err := os.MkdirAll(policy.directory, 0o700); err != nil {
		return "", fmt.Errorf("create backup directory: %w", err)
	}
	target := filepath.Join(policy.directory, backupFileName(filepath.Base(m.path), rotatedAt, policy.compression))
	partial := target + ".partial"

	input, err := os.Open(source)
	if err != nil {
		return "", fmt.Errorf("open snapshot: %w", err)
	}
	defer func() { _ = input.Close() }()

	output, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("create backup: %w", err)
	}
	fail := func(step string, err error) (string, error) {
		_ = output.Close()
		_ = os.Remove(partial)
		return "", fmt.Errorf("%s: %w", step, err)
	}

	compressor, err := policy.compression.newWriter(output)
	if err != nil {
		return fail("create compressor", err)
	}
	if _, err := io.Copy(compressor, input); err != nil {
		return fail("write backup", err)
	}
	if err := compressor.Close(); err != nil {
		return fail("finish compressed stream", err)
	}
	if err := output.Sync(); err != nil {
		return fail("sync backup", err)
	}
	if err := output.Close(); err != nil {
		_ = os.Remove(partial)
		return "", fmt.Errorf("close backup: %w", err)
	}
	if err := os.Rename(partial, target); err != nil {
		_ = os.Remove(partial)
		return "", fmt.Errorf("publish backup: %w", err)
	}
	syncDirectory(policy.directory)
	return target, nil
}

// pruneBackups deletes the oldest archives beyond policy.keep and removes any
// stale partial files. Only files following the backup naming scheme for this
// state path are touched.
func (m *usageManager) pruneBackups(policy rotationPolicy) (int, error) {
	entries, err := os.ReadDir(policy.directory)
	if err != nil {
		return 0, err
	}
	base := filepath.Base(m.path) + "."
	var names []string
	removed := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, base) {
			continue
		}
		stamp, _, _ := strings.Cut(strings.TrimPrefix(name, base), ".")
		if _, err := time.Parse(backupTimeLayout, stamp); err != nil {
			continue
		}
		if strings.HasSuffix(name, ".partial") {
			if err := os.Remove(filepath.Join(policy.directory, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return removed, err
			}
			removed++
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for len(names) > policy.keep {
		if err := os.Remove(filepath.Join(policy.directory, names[0])); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return removed, err
		}
		names = names[1:]
		removed++
	}
	return removed, nil
}

func readLastRotation(db *bolt.DB) (time.Time, error) {
	var last time.Time
	err := db.View(func(tx *bolt.Tx) error {
		meta := tx.Bucket(metaBucketName)
		if meta == nil {
			return nil
		}
		value := meta.Get(lastRotationKey)
		if value == nil {
			return nil
		}
		if len(value) != 8 {
			return errors.New("invalid last_rotation value")
		}
		last = time.Unix(int64(binary.BigEndian.Uint64(value)), 0)
		return nil
	})
	return last, err
}

func writeLastRotation(meta *bolt.Bucket, rotatedAt time.Time) error {
	value := make([]byte, 8)
	binary.BigEndian.PutUint64(value, uint64(rotatedAt.Unix()))
	return meta.Put(lastRotationKey, value)
}

func fileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

func syncDirectory(path string) {
	directory, err := os.Open(path)
	if err != nil {
		return
	}
	_ = directory.Sync()
	_ = directory.Close()
}
