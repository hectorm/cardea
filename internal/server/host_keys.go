package server

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Host key update and rotation as defined in the OpenSSH protocol (section 2.5)
// https://github.com/openssh/openssh-portable/blob/master/PROTOCOL
const (
	hostKeysRequest      = "hostkeys-00@openssh.com"
	hostKeysProveRequest = "hostkeys-prove-00@openssh.com"
	maxHostKeys          = 16
)

func marshalStrings(items [][]byte) []byte {
	var payload []byte
	for _, item := range items {
		payload = append(payload, ssh.Marshal(struct{ Item []byte }{item})...)
	}
	return payload
}

func parseStrings(payload []byte, limit int) ([][]byte, error) {
	var items [][]byte
	for len(payload) > 0 {
		if len(items) == limit {
			return nil, fmt.Errorf("more than %d items", limit)
		}
		var next struct {
			Item []byte
			Rest []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(payload, &next); err != nil {
			return nil, err
		}
		items = append(items, next.Item)
		payload = next.Rest
	}
	return items, nil
}

func hostKeyProofData(sessionID []byte, key ssh.PublicKey) []byte {
	return ssh.Marshal(struct {
		Request   string
		SessionID []byte
		Key       []byte
	}{hostKeysProveRequest, sessionID, key.Marshal()})
}

func (srv *Server) announceHostKeys(conn ssh.Conn) error {
	if len(srv.signers) < 2 {
		return nil
	}

	blobs := make([][]byte, 0, len(srv.signers))
	for _, signer := range srv.signers {
		blobs = append(blobs, signer.PublicKey().Marshal())
	}
	_, _, err := conn.SendRequest(hostKeysRequest, false, marshalStrings(blobs))
	return err
}

func (srv *Server) proveHostKeys(conn ssh.Conn, payload []byte, budget *int) ([]byte, error) {
	// A connection gets as many signatures as host keys
	blobs, err := parseStrings(payload, *budget)
	if err != nil {
		return nil, err
	}

	sigs := make([][]byte, 0, len(blobs))
	for _, blob := range blobs {
		i := slices.IndexFunc(srv.signers, func(signer ssh.Signer) bool {
			return bytes.Equal(signer.PublicKey().Marshal(), blob)
		})
		if i == -1 {
			return nil, fmt.Errorf("not a host key")
		}
		signer := srv.signers[i]
		*budget--
		data := hostKeyProofData(conn.SessionID(), signer.PublicKey())

		var sig *ssh.Signature
		if algoSigner, ok := signer.(ssh.AlgorithmSigner); ok && signer.PublicKey().Type() == ssh.KeyAlgoRSA {
			sig, err = algoSigner.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
		} else {
			sig, err = signer.Sign(rand.Reader, data)
		}
		if err != nil {
			return nil, err
		}
		sigs = append(sigs, ssh.Marshal(sig))
	}

	return marshalStrings(sigs), nil
}

func (srv *Server) interceptHostKeys(conn ssh.Conn, requests <-chan *ssh.Request, host string) <-chan *ssh.Request {
	forwarded := make(chan *ssh.Request)
	go func() {
		defer close(forwarded)
		announced := false
		for req := range requests {
			if req.Type != hostKeysRequest || announced {
				forwarded <- req
				continue
			}
			announced = true
			_ = req.Reply(true, nil)
			// Learn in the background to keep reading requests
			go func() {
				if err := srv.learnHostKeys(conn, host, req.Payload); err != nil {
					slog.Warn("failed to learn host keys", "host", host, "remote_addr", conn.RemoteAddr(), "error", err)
				}
			}()
		}
	}()
	return forwarded
}

func (srv *Server) learnHostKeys(conn ssh.Conn, host string, payload []byte) error {
	blobs, err := parseStrings(payload, maxHostKeys)
	if err != nil {
		return err
	}

	var keys []ssh.PublicKey
	for _, blob := range blobs {
		key, err := ssh.ParsePublicKey(blob)
		if err != nil {
			slog.Debug("skipping announced host key", "host", host, "error", err)
			continue
		}
		// sshd may prove RSA keys with SHA-1
		if _, isCert := key.(*ssh.Certificate); isCert || key.Type() == ssh.KeyAlgoRSA {
			continue
		}
		if slices.ContainsFunc(keys, func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), key.Marshal()) }) {
			return fmt.Errorf("repeated %s key", key.Type())
		}
		keys = append(keys, key)
	}

	srv.hostKeysMu.RLock()
	hkDB := srv.hostKeysDB
	srv.hostKeysMu.RUnlock()

	var khErr *knownhosts.KeyError
	if errors.As(hkDB.cb(host, conn.RemoteAddr(), hostKeyProbe{}), &khErr) {
		for _, want := range khErr.Want {
			_, isCA := hkDB.caLines[want.Line]
			_, isComplex := hkDB.complexLines[want.Line]
			if isCA || isComplex {
				slog.Debug("skipping announced host keys, the host has a certificate authority or a pattern in known hosts", "host", host, "line", want.Line)
				return nil
			}
		}
	}

	var unknown []ssh.PublicKey
	var request [][]byte
	for _, key := range keys {
		err := hkDB.cb(host, conn.RemoteAddr(), key)
		if err == nil {
			continue
		}
		if !errors.As(err, &khErr) {
			// Revoked key
			return err
		}
		if len(khErr.Want)+len(unknown) >= maxHostKeys {
			return fmt.Errorf("more than %d keys", maxHostKeys)
		}
		unknown = append(unknown, key)
		request = append(request, key.Marshal())
	}
	if len(unknown) == 0 {
		return nil
	}

	ok, reply, err := conn.SendRequest(hostKeysProveRequest, true, marshalStrings(request))
	if err != nil {
		// Connection closed
		return nil
	}
	if !ok {
		return fmt.Errorf("no proof of the announced keys")
	}
	sigs, err := parseStrings(reply, len(unknown))
	if err != nil {
		return err
	}
	if len(sigs) != len(unknown) {
		return fmt.Errorf("%d proofs for %d keys", len(sigs), len(unknown))
	}

	// Verify every proof before adding any key
	for i, key := range unknown {
		sig := new(ssh.Signature)
		if err := ssh.Unmarshal(sigs[i], sig); err != nil {
			return err
		}
		if err := key.Verify(hostKeyProofData(conn.SessionID(), key), sig); err != nil {
			return fmt.Errorf("proof of %s key: %w", key.Type(), err)
		}
	}

	for _, key := range unknown {
		if err := srv.addKnownHost(host, conn.RemoteAddr(), key); err != nil {
			return err
		}
	}

	return nil
}
