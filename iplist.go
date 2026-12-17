package argus

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/fsnotify/fsnotify"
	"github.com/phemmer/go-iptrie"
	"go.uber.org/zap"
)

// PrivateRangesToken expands to Caddy's standard private_ranges definition.
const PrivateRangesToken = "private_ranges"

var privateRanges = []string{
	"192.168.0.0/16",
	"172.16.0.0/12",
	"10.0.0.0/8",
	"127.0.0.1/8",
	"fd00::/8",
	"::1/128",
}

const watchDebounce = 150 * time.Millisecond

// parsePrefixEntry parses a bare IP address or CIDR prefix, unmapping IPv4-in-IPv6
// addresses into canonical IPv4 prefixes.
func parsePrefixEntry(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("empty IP/CIDR entry")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
		if p.Addr().Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				return netip.Prefix{}, fmt.Errorf("mapped IPv4 prefix %q is broader than /96", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP address %q: %w", s, err)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// expandEntries expands PrivateRangesToken and strips blanks.
func expandEntries(entries []string) []string {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.EqualFold(entry, PrivateRangesToken) {
			out = append(out, privateRanges...)
			continue
		}
		out = append(out, entry)
	}
	return out
}

// readIPFile reads one bare IP, CIDR, or private_ranges token per line.
// Full-line and inline `#` comments as well as blank lines are ignored.
func readIPFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open IP list %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	var entries []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		entries = append(entries, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read IP list %q: %w", path, err)
	}
	return entries, nil
}

// dualTrie maintains separate IPv4 and IPv6 radix tries so address families
// are never conflated (e.g. `::/0` matches only IPv6, never IPv4, matching
// netip.Prefix.Contains semantics).
type dualTrie struct {
	v4 *iptrie.Trie
	v6 *iptrie.Trie
}

func newDualTrie() *dualTrie {
	return &dualTrie{
		v4: iptrie.NewTrie(),
		v6: iptrie.NewTrie(),
	}
}

func (d *dualTrie) Insert(prefix netip.Prefix, value any) {
	if prefix.Addr().Is4() {
		d.v4.Insert(prefix, value)
	} else {
		d.v6.Insert(prefix, value)
	}
}

func (d *dualTrie) Contains(addr netip.Addr) bool {
	if d == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return d.v4.Contains(addr)
	}
	return d.v6.Contains(addr)
}

func (d *dualTrie) Find(addr netip.Addr) any {
	if d == nil || !addr.IsValid() {
		return nil
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return d.v4.Find(addr)
	}
	return d.v6.Find(addr)
}

// ContainingNetworks returns containing prefixes in ascending prefix length
// with native IPv4 prefixes preserved for IPv4 queries.
func (d *dualTrie) ContainingNetworks(addr netip.Addr) []netip.Prefix {
	if d == nil || !addr.IsValid() {
		return nil
	}
	addr = addr.Unmap()
	if addr.Is4() {
		raw := d.v4.ContainingNetworks(addr)
		out := make([]netip.Prefix, 0, len(raw))
		for _, p := range raw {
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				out = append(out, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96))
			} else if p.Addr().Is4() {
				out = append(out, p)
			}
		}
		return out
	}
	return d.v6.ContainingNetworks(addr)
}

// buildIPTrie compiles entries into a family-segregated dualTrie. When strict
// is true (used for whitelists), any invalid entry returns an error so an
// operator's exemption is never silently dropped; when strict is false (used
// for blacklists), invalid lines are logged and skipped.
func buildIPTrie(entries []string, strict bool, logger *zap.Logger) (*dualTrie, int, error) {
	trie := newDualTrie()
	expanded := expandEntries(entries)
	valid := 0
	for _, entry := range expanded {
		prefix, err := parsePrefixEntry(entry)
		if err != nil {
			if strict {
				return nil, 0, err
			}
			if logger != nil {
				logger.Warn("skipping invalid IP/CIDR entry", zap.String("entry", entry), zap.Error(err))
			}
			continue
		}
		trie.Insert(prefix, struct{}{})
		valid++
	}
	return trie, valid, nil
}

// ipSet holds an atomically swapped IP/CIDR prefix trie backed by optional
// inline entries and an optional hot-reloaded file.
type ipSet struct {
	name       string
	metricName string
	path       string
	inline     []string
	strict     bool
	logger     *zap.Logger

	reloadErrors atomic.Uint64
	trie         atomic.Pointer[dualTrie]
	count        atomic.Int64

	watcher *fileWatcher
}

func newIPSet(name, path string, inline []string, strict bool, logger *zap.Logger) (*ipSet, error) {
	if logger == nil {
		logger = zap.NewNop()
	}
	s := &ipSet{
		name:   name,
		path:   path,
		inline: append([]string(nil), inline...),
		strict: strict,
		logger: logger,
	}
	// Watch before initial load so updates racing startup are never missed.
	if path != "" {
		w, err := newFileWatcher(path, logger, func() {
			if err := s.reload(); err != nil {
				s.reloadErrors.Add(1)
				s.logger.Warn("IP list hot-reload failed; keeping previous snapshot",
					zap.String("list", s.name),
					zap.String("path", s.path),
					zap.Error(err),
				)
			}
		})
		if err != nil {
			logger.Warn("unable to watch IP list file for hot-reload",
				zap.String("list", name),
				zap.String("path", path),
				zap.Error(err),
			)
		} else {
			s.watcher = w
		}
	}
	if err := s.reload(); err != nil {
		if s.watcher != nil {
			s.watcher.Close()
		}
		return nil, err
	}
	return s, nil
}

func (s *ipSet) reload() error {
	entries := append([]string(nil), s.inline...)
	if s.path != "" {
		fileEntries, err := readIPFile(s.path)
		if err != nil {
			return err
		}
		entries = append(entries, fileEntries...)
	}
	trie, count, err := buildIPTrie(entries, s.strict, s.logger)
	if err != nil {
		return err
	}
	s.trie.Store(trie)
	s.count.Store(int64(count))
	s.logger.Info("IP list loaded",
		zap.String("list", s.name),
		zap.String("path", s.path),
		zap.Int("entries", count),
	)
	return nil
}

func (s *ipSet) Contains(addr netip.Addr) bool {
	if s == nil {
		return false
	}
	trie := s.trie.Load()
	if trie == nil {
		return false
	}
	return trie.Contains(addr.Unmap())
}

func (s *ipSet) Count() int64 {
	if s == nil {
		return 0
	}
	return s.count.Load()
}

func (s *ipSet) Close() {
	if s != nil && s.watcher != nil {
		s.watcher.Close()
	}
}

// normalizeHost canonicalizes an HTTP Host header for blacklist comparison:
// lowercase, optional port stripped, trailing dot removed, IPv6 brackets stripped.
func normalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return ""
	}
	if stripped, _, err := net.SplitHostPort(h); err == nil && stripped != "" {
		h = stripped
	}
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return h
}

// dnsSet holds an atomically swapped hot-reloaded Host blacklist set.
type dnsSet struct {
	path         string
	logger       *zap.Logger
	reloadErrors atomic.Uint64
	hosts        atomic.Pointer[map[string]struct{}]
	count        atomic.Int64
	watcher      *fileWatcher
}

func newDNSSet(path string, logger *zap.Logger) (*dnsSet, error) {
	if logger == nil {
		logger = zap.NewNop()
	}
	d := &dnsSet{path: path, logger: logger}
	if path != "" {
		w, err := newFileWatcher(path, logger, func() {
			if err := d.reload(); err != nil {
				d.reloadErrors.Add(1)
				d.logger.Warn("DNS blacklist hot-reload failed; keeping previous snapshot",
					zap.String("path", d.path),
					zap.Error(err),
				)
			}
		})
		if err != nil {
			logger.Warn("unable to watch DNS blacklist file", zap.String("path", path), zap.Error(err))
		} else {
			d.watcher = w
		}
	}
	if err := d.reload(); err != nil {
		if d.watcher != nil {
			d.watcher.Close()
		}
		return nil, err
	}
	return d, nil
}

func (d *dnsSet) reload() error {
	set := make(map[string]struct{})
	if d.path != "" {
		f, err := os.Open(d.path)
		if err != nil {
			return fmt.Errorf("open DNS blacklist %q: %w", d.path, err)
		}
		defer func() { _ = f.Close() }()

		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
			line = normalizeHost(line)
			if line == "" {
				continue
			}
			set[line] = struct{}{}
		}
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("read DNS blacklist %q: %w", d.path, err)
		}
	}
	d.hosts.Store(&set)
	d.count.Store(int64(len(set)))
	d.logger.Info("DNS blacklist loaded",
		zap.String("path", d.path),
		zap.Int("entries", len(set)),
	)
	return nil
}

func (d *dnsSet) Contains(host string) bool {
	if d == nil {
		return false
	}
	m := d.hosts.Load()
	if m == nil || len(*m) == 0 {
		return false
	}
	norm := normalizeHost(host)
	if norm == "" {
		return false
	}
	_, ok := (*m)[norm]
	return ok
}

func (d *dnsSet) Count() int64 {
	if d == nil {
		return 0
	}
	return d.count.Load()
}

func (d *dnsSet) Close() {
	if d != nil && d.watcher != nil {
		d.watcher.Close()
	}
}

// fileWatcher watches the parent directory of targetPath so both in-place edits
// (Write) and atomic renames (Create/Rename) trigger debounced reloads.
type fileWatcher struct {
	watcher *fsnotify.Watcher
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
}

func newFileWatcher(targetPath string, logger *zap.Logger, onChange func()) (*fileWatcher, error) {
	absPath, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(absPath)
	base := filepath.Base(absPath)

	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	if err := w.Add(dir); err != nil {
		_ = w.Close()
		return nil, err
	}

	fw := &fileWatcher{
		watcher: w,
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}

	go func() {
		defer close(fw.done)
		var timer *time.Timer
		var timerC <-chan time.Time
		stopTimer := func() {
			if timer != nil {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer = nil
				timerC = nil
			}
		}
		defer stopTimer()

		for {
			select {
			case <-fw.stop:
				return
			case ev, ok := <-w.Events:
				if !ok {
					return
				}
				if filepath.Base(ev.Name) != base {
					continue
				}
				if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename|fsnotify.Remove|fsnotify.Chmod) == 0 {
					continue
				}
				if timer == nil {
					timer = time.NewTimer(watchDebounce)
					timerC = timer.C
				} else {
					timer.Reset(watchDebounce)
				}
			case <-timerC:
				timer = nil
				timerC = nil
				onChange()
			case err, ok := <-w.Errors:
				if !ok {
					return
				}
				if logger != nil {
					logger.Warn("file watcher error", zap.String("path", absPath), zap.Error(err))
				}
			}
		}
	}()

	return fw, nil
}

func (fw *fileWatcher) Close() {
	if fw == nil {
		return
	}
	fw.once.Do(func() {
		close(fw.stop)
		_ = fw.watcher.Close()
		<-fw.done
	})
}

// Only Caddy resolves trusted proxies. Never interpret forwarding headers here.
func clientAddress(r *http.Request, trustCaddy bool) (netip.Addr, error) {
	if trustCaddy {
		if ip, ok := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string); ok {
			if addr, err := netip.ParseAddr(ip); err == nil {
				return addr.Unmap(), nil
			}
		}
	}
	return remoteAddress(r.RemoteAddr)
}

// remoteAddress extracts the direct peer IP address from r.RemoteAddr.
// Client-controlled headers such as X-Forwarded-For are intentionally ignored.
func remoteAddress(remote string) (netip.Addr, error) {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return ap.Addr().Unmap(), nil
	}
	addr, err := netip.ParseAddr(strings.Trim(remote, "[]"))
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}
