//go:build linux || windows

package tpm

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"os"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/ssh"

	"github.com/hectorm/cardea/internal/utils/disk"
)

var _ Signer = (*BlobSigner)(nil)

type Device struct {
	tpm     transport.TPMCloser
	srk     srkContext
	keyAuth []byte
	signers []*BlobSigner
	mu      sync.Mutex
	closed  bool
}

type BlobSigner struct {
	device    *Device
	key       tpm2.NamedHandle
	sshPubKey ssh.PublicKey
	closed    bool
}

func OpenDevice(devicePath string, opts *KeyOptions) (*Device, error) {
	if devicePath == "" {
		return nil, fmt.Errorf("tpm device path is required")
	}
	if opts == nil {
		opts = &KeyOptions{}
	}

	if len(opts.KeyAuth) > sha256.Size {
		return nil, fmt.Errorf("tpm key auth must be at most %d bytes, got %d", sha256.Size, len(opts.KeyAuth))
	}
	if bytes.IndexByte(opts.KeyAuth, 0) != -1 {
		return nil, fmt.Errorf("tpm key auth must not contain NUL bytes")
	}
	if bytes.IndexByte(opts.ParentAuth, 0) != -1 {
		return nil, fmt.Errorf("tpm parent auth must not contain NUL bytes")
	}
	if len(opts.KeyAuth) == 0 {
		slog.Warn("tpm key auth is not set")
	}

	opener := opts.Opener
	if opener == nil {
		opener = DefaultOpener
	}

	t, err := opener(devicePath)
	if err != nil {
		return nil, fmt.Errorf("open tpm device: %w", err)
	}
	slog.Debug("tpm device opened", "device", devicePath)

	srk, err := getOrCreateSRK(t, opts)
	if err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("prepare srk: %w", err)
	}

	return &Device{
		tpm:     t,
		srk:     srk,
		keyAuth: bytes.Clone(opts.KeyAuth),
	}, nil
}

func (d *Device) NewBlobSigner(blobPath string) (_ Signer, err error) {
	if blobPath == "" {
		return nil, fmt.Errorf("tpm blob path is required")
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	var key tpm2.NamedHandle
	var pubKey *ecdsa.PublicKey
	var newBlob *KeyBlob

	defer func() {
		if err != nil && key.Handle != 0 {
			flushContext(d.tpm, key.Handle)
		}
	}()

	blobBytes, readErr := disk.ReadFile(blobPath)
	switch {
	case readErr == nil:
		blob, err := UnmarshalKeyBlob(blobBytes)
		if err != nil {
			return nil, fmt.Errorf("parse blob: %w", err)
		}

		key, pubKey, err = loadKeyBlob(d.tpm, d.srk.handle, blob)
		if err != nil {
			return nil, fmt.Errorf("load blob: %w", err)
		}
		slog.Debug("tpm key loaded", "blob", blobPath)
	case os.IsNotExist(readErr):
		newBlob, key, pubKey, err = createKeyBlob(d.tpm, d.srk.handle, d.keyAuth)
		if err != nil {
			return nil, fmt.Errorf("create blob: %w", err)
		}
	default:
		return nil, fmt.Errorf("read blob: %w", readErr)
	}

	sshPub, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		return nil, fmt.Errorf("ssh public key: %w", err)
	}

	signer := &BlobSigner{
		device:    d,
		key:       key,
		sshPubKey: sshPub,
	}

	probe := []byte("cardea tpm key self-test")
	sig, err := signer.sign(probe)
	if err != nil {
		return nil, fmt.Errorf("key self-test: %w", err)
	}
	if err := signer.sshPubKey.Verify(probe, sig); err != nil {
		return nil, fmt.Errorf("key self-test: %w", err)
	}

	if newBlob != nil {
		serialized, err := newBlob.Marshal()
		if err != nil {
			return nil, fmt.Errorf("marshal blob: %w", err)
		}
		if err := disk.CreateFile(blobPath, serialized, 0o600); err != nil {
			return nil, fmt.Errorf("write blob: %w", err)
		}
		slog.Debug("tpm key created", "blob", blobPath, "curve", pubKey.Params().Name)
	}

	d.signers = append(d.signers, signer)

	return signer, nil
}

func (d *Device) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.closed {
		return nil
	}
	d.closed = true

	for _, signer := range d.signers {
		signer.close()
	}

	if d.srk.transient {
		flushContext(d.tpm, d.srk.handle.Handle)
	}

	clear(d.keyAuth)

	return d.tpm.Close()
}

func (s *BlobSigner) PublicKey() ssh.PublicKey {
	return s.sshPubKey
}

func (s *BlobSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	s.device.mu.Lock()
	defer s.device.mu.Unlock()

	return s.sign(data)
}

func (s *BlobSigner) sign(data []byte) (*ssh.Signature, error) {
	if s.closed {
		return nil, fmt.Errorf("signer closed")
	}

	var digest []byte
	var hashAlg tpm2.TPMIAlgHash
	switch s.sshPubKey.Type() {
	case ssh.KeyAlgoECDSA384:
		sum := sha512.Sum384(data)
		digest, hashAlg = sum[:], tpm2.TPMAlgSHA384
	case ssh.KeyAlgoECDSA256:
		sum := sha256.Sum256(data)
		digest, hashAlg = sum[:], tpm2.TPMAlgSHA256
	default:
		return nil, fmt.Errorf("unsupported signing key type: %s", s.sshPubKey.Type())
	}

	keyHandle := tpm2.AuthHandle{
		Handle: s.key.Handle,
		Name:   s.key.Name,
		Auth:   keyAuthSession(s.device.srk.handle.Handle, s.device.srk.pub, s.device.keyAuth),
	}
	signCmd := tpm2.Sign{
		KeyHandle: keyHandle,
		Digest:    tpm2.TPM2BDigest{Buffer: digest},
		InScheme: tpm2.TPMTSigScheme{
			Scheme: tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUSigScheme(
				tpm2.TPMAlgECDSA,
				&tpm2.TPMSSchemeHash{HashAlg: hashAlg},
			),
		},
		Validation: tpm2.TPMTTKHashCheck{
			Tag:       tpm2.TPMSTHashCheck,
			Hierarchy: tpm2.TPMRHNull,
		},
	}

	resp, err := signCmd.Execute(s.device.tpm)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}

	ecdsaSig, err := resp.Signature.Signature.ECDSA()
	if err != nil {
		return nil, fmt.Errorf("parse ecdsa signature: %w", err)
	}

	rInt := new(big.Int).SetBytes(ecdsaSig.SignatureR.Buffer)
	sInt := new(big.Int).SetBytes(ecdsaSig.SignatureS.Buffer)
	sig := &ssh.Signature{
		Format: s.sshPubKey.Type(),
		Blob:   ssh.Marshal(struct{ R, S *big.Int }{rInt, sInt}),
	}

	return sig, nil
}

func (s *BlobSigner) Close() error {
	s.device.mu.Lock()
	defer s.device.mu.Unlock()

	s.close()

	return nil
}

func (s *BlobSigner) close() {
	if s.closed {
		return
	}
	s.closed = true

	flushContext(s.device.tpm, s.key.Handle)
}
