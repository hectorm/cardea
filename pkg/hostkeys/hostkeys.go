package hostkeys

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"

	"golang.org/x/crypto/ssh"
)

const (
	MaxInputSize = 256 * 1024 * 1024 // 256MB
)

type KnownHost struct {
	Marker  string
	Hosts   []string
	Key     ssh.PublicKey
	Comment string
}

type Warning struct {
	Message string
	Line    int
}

func ParseFile(content []byte) ([]KnownHost, []Warning, error) {
	if len(content) > MaxInputSize {
		return nil, nil, fmt.Errorf("known_hosts content exceeds maximum size of %d bytes", MaxInputSize)
	}

	var knownHosts []KnownHost
	var warnings []Warning

	lineNum := 0
	for line := range bytes.SplitSeq(content, []byte("\n")) {
		lineNum++

		knownHost, err := ParseLine(line)
		if errors.Is(err, io.EOF) {
			continue
		}
		if err != nil {
			warnings = append(warnings, Warning{Message: err.Error(), Line: lineNum})
			continue
		}

		knownHosts = append(knownHosts, *knownHost)
	}

	return knownHosts, warnings, nil
}

func ParseLine(line []byte) (*KnownHost, error) {
	// Reject lines that knownhosts would silently skip
	marker, hosts, key, comment, _, err := ssh.ParseKnownHosts(line)
	if trimmed := bytes.TrimSpace(line); errors.Is(err, io.EOF) && len(trimmed) > 0 && trimmed[0] != '#' {
		return nil, errors.New("missing key")
	}
	if err != nil {
		return nil, err
	}
	if !slices.Contains([]string{"", "cert-authority", "revoked"}, marker) {
		return nil, fmt.Errorf("unknown marker @%s", marker)
	}

	return &KnownHost{Marker: marker, Hosts: hosts, Key: key, Comment: comment}, nil
}
