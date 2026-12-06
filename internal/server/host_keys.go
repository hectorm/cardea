package server

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"
)

// Host key update and rotation as defined in the OpenSSH protocol (section 2.5)
// https://github.com/openssh/openssh-portable/blob/master/PROTOCOL
const (
	hostKeysRequest      = "hostkeys-00@openssh.com"
	hostKeysProveRequest = "hostkeys-prove-00@openssh.com"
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
