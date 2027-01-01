package authkeys

import (
	"bytes"
	"fmt"
	"net"
	"path"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hectorm/cardea/pkg/timewindow"
)

const (
	MaxInputSize           = 256 * 1024 * 1024 // 256MB
	MaxPermitConnectLength = 1024
	MaxPermitTCPLength     = 512
	MaxPermitSocketLength  = 512
	MaxTOTPLength          = 64
)

var defaultPermitOpens = []PermitTCP{
	{Host: "localhost", Port: "1-65535"},
	{Host: "127.0.0.1/8", Port: "1-65535"},
	{Host: "::1/128", Port: "1-65535"},
}

type AuthorizedKey struct {
	*AuthorizedKeyOptions
	Comment string `json:"comment"`
}

type AuthorizedKeyOptions struct {
	PermitConnects      []PermitConnect        `json:"permit_connects"`
	PermitOpens         []PermitTCP            `json:"permit_opens"`
	PermitListens       []PermitTCP            `json:"permit_listens"`
	PermitSocketOpens   []PermitSocket         `json:"permit_socket_opens"`
	PermitSocketListens []PermitSocket         `json:"permit_socket_listens"`
	StartTime           *time.Time             `json:"start_time"`
	ExpiryTime          *time.Time             `json:"expiry_time"`
	TimeWindow          *timewindow.TimeWindow `json:"time_window"`
	Froms               []string               `json:"froms"`
	TOTP                string                 `json:"totp"`
	Command             string                 `json:"command"`
	Environments        []Environment          `json:"environments"`
	NoPty               bool                   `json:"no_pty"`
	NoPortForwarding    bool                   `json:"no_port_forwarding"`
	NoSocketForwarding  bool                   `json:"no_socket_forwarding"`
	NoRecording         bool                   `json:"no_recording"`
}

func (o AuthorizedKeyOptions) clone() *AuthorizedKeyOptions {
	o.PermitConnects = slices.Clip(o.PermitConnects)
	o.PermitOpens = slices.Clip(o.PermitOpens)
	o.PermitListens = slices.Clip(o.PermitListens)
	o.PermitSocketOpens = slices.Clip(o.PermitSocketOpens)
	o.PermitSocketListens = slices.Clip(o.PermitSocketListens)
	if o.TimeWindow != nil {
		o.TimeWindow = &timewindow.TimeWindow{Windows: slices.Clip(o.TimeWindow.Windows)}
	}
	o.Froms = slices.Clip(o.Froms)
	o.Environments = slices.Clip(o.Environments)
	return &o
}

type PermitConnect struct {
	User string `json:"user"`
	Host string `json:"host"`
	Port string `json:"port"`
}

type PermitTCP struct {
	Host string `json:"host"`
	Port string `json:"port"`
}

type PermitSocket struct {
	Path string `json:"path"`
}

type Environment struct {
	Sign  string `json:"sign"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Warning struct {
	Message string
	Line    int
	Context string
}

func ParseFile(content []byte) (map[string][]AuthorizedKey, []Warning, error) {
	if len(content) > MaxInputSize {
		return nil, nil, fmt.Errorf("authorized_keys content exceeds maximum size of %d bytes", MaxInputSize)
	}

	authKeysDB := make(map[string][]AuthorizedKey)
	var warnings []Warning

	type keyEntry struct {
		marshal string
		comment string
		opts    []string
	}
	keyCache := make(map[string]keyEntry)

	preprocess(string(content), func(line preprocessedLine) {
		opts, rest := cutOptions(line.segments[0])
		line.segments[0] = rest
		ruleOpts, err := parseOptions(&AuthorizedKeyOptions{}, opts)
		if err != nil {
			warnings = append(warnings, Warning{Message: err.Error(), Line: line.line, Context: line.rawContext()})
			return
		}

		var keys []keyEntry
		var keyOpts []*AuthorizedKeyOptions
		for _, seg := range line.segments {
			key, ok := keyCache[string(seg)]
			if !ok {
				publicKey, comment, opts, err := ParseKey(seg)
				if err != nil {
					warnings = append(warnings, Warning{Message: err.Error(), Line: line.line, Context: line.rawContext()})
					return
				}
				key = keyEntry{string(publicKey.Marshal()), comment, opts}
				keyCache[string(seg)] = key
			}

			authKeyOpts := ruleOpts
			if len(key.opts) > 0 {
				authKeyOpts, err = parseOptions(ruleOpts, key.opts)
				if err != nil {
					warnings = append(warnings, Warning{Message: err.Error(), Line: line.line, Context: line.rawContext()})
					return
				}
			}
			if len(authKeyOpts.PermitConnects) == 0 {
				warnings = append(warnings, Warning{Message: "missing required 'permitconnect' option", Line: line.line, Context: line.rawContext()})
				return
			}
			keys = append(keys, key)
			keyOpts = append(keyOpts, authKeyOpts)
		}

		for i, k := range keys {
			if len(keyOpts[i].PermitOpens) == 0 {
				keyOpts[i].PermitOpens = defaultPermitOpens
			}
			authKeysDB[k.marshal] = append(authKeysDB[k.marshal], AuthorizedKey{AuthorizedKeyOptions: keyOpts[i], Comment: k.comment})
		}
	}, func(w Warning) {
		warnings = append(warnings, w)
	})

	return authKeysDB, warnings, nil
}

func ParseKey(line []byte) (ssh.PublicKey, string, []string, error) {
	publicKey, comment, opts, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		return nil, "", nil, err
	}
	return publicKey, comment, opts, nil
}

func cutOptions(line []byte) (opts []string, rest []byte) {
	start := 0
	inQuote := false
	for i, c := range line {
		switch {
		case c == '"' && (i == 0 || line[i-1] != '\\'):
			inQuote = !inQuote
		case !inQuote && (c == ',' || c == ' ' || c == '\t'):
			if i > start {
				opts = append(opts, string(line[start:i]))
				rest = line[i:]
			}
			start = i + 1
			if c != ',' {
				if bytes.HasPrefix(bytes.TrimSpace(line[i:]), []byte(",")) {
					return nil, nil
				}
				return opts, rest
			}
		}
	}
	return nil, nil
}

func parseOptions(base *AuthorizedKeyOptions, opts []string) (*AuthorizedKeyOptions, error) {
	authKeyOpts := base.clone()

	for _, opt := range opts {
		name, val, ok := SplitOption(opt)
		if !ok {
			return nil, fmt.Errorf("malformed option: %s", opt)
		}

		switch name {
		case "permitconnect":
			for v := range strings.SplitSeq(val, ",") {
				permitconnect, err := ParsePermitConnect(v)
				if err != nil {
					return nil, fmt.Errorf("invalid permitconnect: %w", err)
				}
				authKeyOpts.PermitConnects = append(authKeyOpts.PermitConnects, permitconnect)
			}
		case "permitopen":
			for v := range strings.SplitSeq(val, ",") {
				permitopen, err := ParsePermitTCP(v)
				if err != nil {
					return nil, fmt.Errorf("invalid permitopen: %w", err)
				}
				authKeyOpts.PermitOpens = append(authKeyOpts.PermitOpens, permitopen)
			}
		case "permitlisten":
			for v := range strings.SplitSeq(val, ",") {
				permitlisten, err := ParsePermitTCP(v)
				if err != nil {
					return nil, fmt.Errorf("invalid permitlisten: %w", err)
				}
				authKeyOpts.PermitListens = append(authKeyOpts.PermitListens, permitlisten)
			}
		case "permitsocketopen":
			permitsocketopen, err := ParsePermitSocket(val)
			if err != nil {
				return nil, fmt.Errorf("invalid permitsocketopen: %w", err)
			}
			authKeyOpts.PermitSocketOpens = append(authKeyOpts.PermitSocketOpens, permitsocketopen)
		case "permitsocketlisten":
			permitsocketlisten, err := ParsePermitSocket(val)
			if err != nil {
				return nil, fmt.Errorf("invalid permitsocketlisten: %w", err)
			}
			authKeyOpts.PermitSocketListens = append(authKeyOpts.PermitSocketListens, permitsocketlisten)
		case "start-time":
			t, err := ParseTimespec(val)
			if err != nil {
				return nil, fmt.Errorf("invalid start-time: %w", err)
			}
			if authKeyOpts.StartTime == nil || t.After(*authKeyOpts.StartTime) {
				authKeyOpts.StartTime = &t
			}
		case "expiry-time":
			t, err := ParseTimespec(val)
			if err != nil {
				return nil, fmt.Errorf("invalid expiry-time: %w", err)
			}
			if authKeyOpts.ExpiryTime == nil || t.Before(*authKeyOpts.ExpiryTime) {
				authKeyOpts.ExpiryTime = &t
			}
		case "time-window":
			tw, err := timewindow.Parse(val)
			if err != nil {
				return nil, fmt.Errorf("invalid time-window: %w", err)
			}
			if authKeyOpts.TimeWindow != nil {
				authKeyOpts.TimeWindow.Windows = append(authKeyOpts.TimeWindow.Windows, tw.Windows...)
			} else {
				authKeyOpts.TimeWindow = tw
			}
		case "from":
			for v := range strings.SplitSeq(val, ",") {
				from, err := ParseFrom(v)
				if err != nil {
					return nil, fmt.Errorf("invalid from: %w", err)
				}
				authKeyOpts.Froms = append(authKeyOpts.Froms, from)
			}
		case "totp":
			id, err := ParseTOTP(val)
			if err != nil {
				return nil, fmt.Errorf("invalid totp: %w", err)
			}
			authKeyOpts.TOTP = id
		case "command":
			authKeyOpts.Command = val
		case "environment":
			environment, err := ParseEnvironment(val)
			if err != nil {
				return nil, fmt.Errorf("invalid environment: %w", err)
			}
			authKeyOpts.Environments = append(authKeyOpts.Environments, environment)
		case "no-pty":
			authKeyOpts.NoPty = true
		case "pty":
			authKeyOpts.NoPty = false
		case "no-port-forwarding":
			authKeyOpts.NoPortForwarding = true
		case "port-forwarding":
			authKeyOpts.NoPortForwarding = false
		case "no-socket-forwarding":
			authKeyOpts.NoSocketForwarding = true
		case "socket-forwarding":
			authKeyOpts.NoSocketForwarding = false
		case "restrict":
			authKeyOpts.NoPty = true
			authKeyOpts.NoPortForwarding = true
			authKeyOpts.NoSocketForwarding = true
		case "no-recording":
			authKeyOpts.NoRecording = true
		case "recording":
			authKeyOpts.NoRecording = false
		default:
			return nil, fmt.Errorf("unknown option: %s", name)
		}
	}

	return authKeyOpts, nil
}

func SplitOption(s string) (name, value string, ok bool) {
	name, quoted, hasValue := strings.Cut(s, "=")
	if !hasValue {
		return name, "", true
	}

	if len(quoted) < 2 || quoted[0] != '"' {
		return "", "", false
	}

	var b strings.Builder
	for i := 1; i < len(quoted); i++ {
		switch quoted[i] {
		case '\\':
			if i+1 < len(quoted) && quoted[i+1] == '"' {
				b.WriteByte('"')
				i++
			} else {
				b.WriteByte('\\')
			}
		case '"':
			if i != len(quoted)-1 {
				return "", "", false // garbage after closing quote
			}
			return name, b.String(), true
		default:
			b.WriteByte(quoted[i])
		}
	}
	return "", "", false // no closing quote
}

func ParsePermitConnect(s string) (PermitConnect, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return PermitConnect{}, fmt.Errorf("empty value")
	}
	if len(s) > MaxPermitConnectLength {
		return PermitConnect{}, fmt.Errorf("exceeds maximum length of %d", MaxPermitConnectLength)
	}

	canonicalizeHost := func(host string) (string, bool) {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String(), true
		}
		return strings.ToLower(host), false
	}
	normalizeHost := func(host string) (string, bool) {
		bracketed := strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]")
		if bracketed {
			host = host[1 : len(host)-1]
		}
		if host == "" {
			return "", false
		}
		host, isIP := canonicalizeHost(host)
		if !isIP && !bracketed && strings.Contains(host, ":") {
			return "", false
		}
		return host, true
	}

	// Try format <user>@<host>[:<port>]
	if user, addr, ok := strings.CutLast(s, "@"); ok {
		if user != "" && addr != "" {
			host, port, err := net.SplitHostPort(addr)
			if err == nil && host != "" && port != "" {
				host, _ = canonicalizeHost(host)
				return PermitConnect{User: user, Host: host, Port: port}, nil
			}
			if host, ok := normalizeHost(addr); ok {
				return PermitConnect{User: user, Host: host, Port: "22"}, nil
			}
		}
	}

	// Try format <user>+<host>[+<port>]
	if parts := strings.Split(s, "+"); len(parts) == 2 || len(parts) == 3 {
		user, host, port := parts[0], parts[1], "22"
		if len(parts) == 3 {
			port = parts[2]
		}
		if user != "" && port != "" {
			if host, ok := normalizeHost(host); ok {
				return PermitConnect{User: user, Host: host, Port: port}, nil
			}
		}
	}

	return PermitConnect{}, fmt.Errorf("expected <user>@<host>[:<port>] or <user>+<host>[+<port>], got %s", s)
}

func ParsePermitTCP(s string) (PermitTCP, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return PermitTCP{}, fmt.Errorf("empty value")
	}
	if len(s) > MaxPermitTCPLength {
		return PermitTCP{}, fmt.Errorf("exceeds maximum length of %d", MaxPermitTCPLength)
	}

	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" || port == "" {
		return PermitTCP{}, fmt.Errorf("expected <host>:<port>, got %s", s)
	}

	return PermitTCP{Host: host, Port: port}, nil
}

func ParsePermitSocket(s string) (PermitSocket, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return PermitSocket{}, fmt.Errorf("empty value")
	}
	if len(s) > MaxPermitSocketLength {
		return PermitSocket{}, fmt.Errorf("exceeds maximum length of %d", MaxPermitSocketLength)
	}

	if s == "*" {
		return PermitSocket{Path: s}, nil
	}

	s = path.Clean(s)
	return PermitSocket{Path: s}, nil
}

func ParseTimespec(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("empty timespec")
	}

	isUTC := false
	if last := s[len(s)-1]; last == 'Z' || last == 'z' {
		isUTC = true
		s = s[:len(s)-1]
	}

	for _, c := range s {
		if c < '0' || c > '9' {
			return time.Time{}, fmt.Errorf("invalid timespec %q", s)
		}
	}

	loc := time.Local
	if isUTC {
		loc = time.UTC
	}

	var year, month, day, hour, minute, second int

	switch len(s) {
	case 8: // YYYYMMDD
		n, err := fmt.Sscanf(s, "%04d%02d%02d", &year, &month, &day)
		if err != nil || n != 3 {
			return time.Time{}, fmt.Errorf("invalid date format %q", s)
		}
	case 12: // YYYYMMDDHHMM
		n, err := fmt.Sscanf(s, "%04d%02d%02d%02d%02d", &year, &month, &day, &hour, &minute)
		if err != nil || n != 5 {
			return time.Time{}, fmt.Errorf("invalid datetime format %q", s)
		}
	case 14: // YYYYMMDDHHMMSS
		n, err := fmt.Sscanf(s, "%04d%02d%02d%02d%02d%02d", &year, &month, &day, &hour, &minute, &second)
		if err != nil || n != 6 {
			return time.Time{}, fmt.Errorf("invalid datetime format %q", s)
		}
	default:
		return time.Time{}, fmt.Errorf("invalid timespec length: expected 8, 9, 12, 13, 14, or 15 characters")
	}

	// Validate ranges
	if month < 1 || month > 12 {
		return time.Time{}, fmt.Errorf("invalid month %d", month)
	}
	if day < 1 || day > 31 {
		return time.Time{}, fmt.Errorf("invalid day %d", day)
	}
	if hour < 0 || hour > 23 {
		return time.Time{}, fmt.Errorf("invalid hour %d", hour)
	}
	if minute < 0 || minute > 59 {
		return time.Time{}, fmt.Errorf("invalid minute %d", minute)
	}
	if second < 0 || second > 59 {
		return time.Time{}, fmt.Errorf("invalid second %d", second)
	}

	// Create time and validate the date is real
	t := time.Date(year, time.Month(month), day, hour, minute, second, 0, loc)
	if t.Year() != year || int(t.Month()) != month || t.Day() != day {
		return time.Time{}, fmt.Errorf("invalid date: %04d-%02d-%02d does not exist", year, month, day)
	}

	return t, nil
}

func ParseFrom(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("empty value")
	}

	return s, nil
}

func ParseTOTP(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("empty value")
	}
	if len(s) > MaxTOTPLength {
		return "", fmt.Errorf("exceeds maximum length of %d", MaxTOTPLength)
	}

	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '@' || c == '-') {
			return "", fmt.Errorf("ID %q contains disallowed characters", s)
		}
	}

	return s, nil
}

func ParseEnvironment(s string) (Environment, error) {
	if len(s) > 0 && (s[0] == '+' || s[0] == '-') {
		pattern := s[1:]
		if pattern == "" {
			return Environment{}, fmt.Errorf("empty pattern")
		}
		for _, c := range pattern {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '*' || c == '?' || c == '[' || c == ']') {
				return Environment{}, fmt.Errorf("pattern %q contains disallowed characters", pattern)
			}
		}
		if _, err := path.Match(pattern, ""); err != nil {
			return Environment{}, fmt.Errorf("pattern %q is malformed: %w", pattern, err)
		}
		return Environment{Sign: string(s[0]), Name: pattern}, nil
	}

	i := strings.IndexByte(s, '=')
	if i < 1 {
		return Environment{}, fmt.Errorf("expected NAME=value, got %s", s)
	}

	name := s[:i]
	for _, c := range name {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return Environment{}, fmt.Errorf("variable name %q contains disallowed characters", name)
		}
	}

	return Environment{Name: name, Value: s[i+1:]}, nil
}
