package app

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

type LogLevel string

const (
	LogInfo  LogLevel = "INFO"
	LogWarn  LogLevel = "WARN"
	LogError LogLevel = "ERROR"
)

const defaultLogCapacity = 1000

type LogEntry struct {
	ID      uint64
	Time    time.Time
	Level   LogLevel
	Message string
}

// LogStore is a thread-safe bounded ring buffer of structured runtime logs.
type LogStore struct {
	mu      sync.Mutex
	entries []LogEntry
	cap     int
	head    int
	count   int
	nextID      uint64
	changed     chan struct{}
	subscribers map[chan struct{}]struct{}
}

// NewLogStore creates a bounded LogStore holding up to capacity entries.
func NewLogStore(capacity int) *LogStore {
	if capacity <= 0 {
		capacity = defaultLogCapacity
	}
	return &LogStore{
		entries:     make([]LogEntry, capacity),
		cap:         capacity,
		changed:     make(chan struct{}, 1),
		subscribers: make(map[chan struct{}]struct{}),
	}
}

func (l *LogStore) signalLocked() {
	select {
	case l.changed <- struct{}{}:
	default:
	}
	for ch := range l.subscribers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (l *LogStore) Add(level LogLevel, message string) {
	if l == nil {
		return
	}
	message = redactSensitive(strings.TrimSpace(message))
	if message == "" {
		return
	}
	if level == "" {
		level = LogInfo
	}
	l.mu.Lock()
	l.nextID++
	entry := LogEntry{
		ID:      l.nextID,
		Time:    time.Now(),
		Level:   level,
		Message: message,
	}
	if l.count < l.cap {
		idx := (l.head + l.count) % l.cap
		l.entries[idx] = entry
		l.count++
	} else {
		l.entries[l.head] = entry
		l.head = (l.head + 1) % l.cap
	}
	l.signalLocked()
	l.mu.Unlock()
}

func (l *LogStore) Addf(level LogLevel, format string, args ...any) {
	l.Add(level, fmt.Sprintf(format, args...))
}

func (l *LogStore) Entries() []LogEntry {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]LogEntry, l.count)
	for i := 0; i < l.count; i++ {
		out[i] = l.entries[(l.head+i)%l.cap]
	}
	return out
}

func (l *LogStore) FormatAll() string {
	entries := l.Entries()
	if len(entries) == 0 {
		return ""
	}
	var b strings.Builder
	for i, entry := range entries {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%s [%s] %s", entry.Time.Format("2006-01-02 15:04:05"), entry.Level, entry.Message)
	}
	return b.String()
}

func (l *LogStore) Clear() {
	if l == nil {
		return
	}
	l.mu.Lock()
	clear(l.entries)
	l.head = 0
	l.count = 0
	l.signalLocked()
	l.mu.Unlock()
}

func (l *LogStore) Changes() <-chan struct{} {
	if l == nil {
		return nil
	}
	return l.changed
}

// Subscribe registers an independent buffered change channel and returns an
// idempotent unsubscribe function so multiple consumers never steal updates
// from each other.
func (l *LogStore) Subscribe() (<-chan struct{}, func()) {
	if l == nil {
		return nil, func() {}
	}
	ch := make(chan struct{}, 1)
	l.mu.Lock()
	if l.subscribers == nil {
		l.subscribers = make(map[chan struct{}]struct{})
	}
	l.subscribers[ch] = struct{}{}
	l.mu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			l.mu.Lock()
			delete(l.subscribers, ch)
			l.mu.Unlock()
		})
	}
	return ch, unsubscribe
}

// RedactURL strips userinfo, query parameters, and fragments from a URL before logging.
func RedactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<redacted>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

var (
	secretQueryRe  = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|sid|ticket|token|access_token|refresh_token)=([^&\s"';]+)`)
	secretHeaderRe = regexp.MustCompile(`(?i)\b(authorization|cookie|set-cookie|x-sdp-signature|x-request-sig|x-response-sig)\s*:\s*([^\r\n]+)`)
)

func redactSensitive(message string) string {
	if message == "" {
		return message
	}
	message = secretQueryRe.ReplaceAllString(message, "$1=<redacted>")
	message = secretHeaderRe.ReplaceAllString(message, "$1: <redacted>")
	return message
}
