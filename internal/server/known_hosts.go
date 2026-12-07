package server

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/hectorm/cardea/pkg/hostkeys"
)

type hostKeysDB struct {
	cb           ssh.HostKeyCallback
	caLines      map[int]struct{}
	complexLines map[int]struct{}
}

func (srv *Server) newHostKeysDB(path string) (*hostKeysDB, error) {
	path = filepath.Clean(path)

	if f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600); err == nil {
		_ = f.Close()
	} else if !os.IsExist(err) {
		return nil, err
	}

	cb, err := knownhosts.New(path)
	if err != nil {
		return nil, err
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	caLines := make(map[int]struct{})
	complexLines := make(map[int]struct{})
	sc := bufio.NewScanner(f)
	for lineNum := 1; sc.Scan(); lineNum++ {
		knownHost, err := hostkeys.ParseLine(sc.Bytes())
		if errors.Is(err, io.EOF) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: line %d: %w", path, lineNum, err)
		}

		if knownHost.Marker == "cert-authority" {
			caLines[lineNum] = struct{}{}
		} else if len(knownHost.Hosts) > 2 || strings.ContainsAny(strings.Join(knownHost.Hosts, ","), "*?") {
			complexLines[lineNum] = struct{}{}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	return &hostKeysDB{cb: cb, caLines: caLines, complexLines: complexLines}, nil
}

type hostKeyProbe struct{}

func (hostKeyProbe) Type() string {
	return ""
}

func (hostKeyProbe) Marshal() []byte {
	return nil
}

func (hostKeyProbe) Verify([]byte, *ssh.Signature) error {
	return errors.ErrUnsupported
}
