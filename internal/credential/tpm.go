package credential

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/hectorm/cardea/internal/tpm"
)

var _ Provider = (*TPMKeyProvider)(nil)

type TPMKeyProvider struct {
	device  *tpm.Device
	signers []ssh.Signer
}

// Key blobs of previous versions
var previousKeyBlobs = map[string][]string{
	"tpm_key_ecdsa.blob": {"tpm_key.blob"},
}

func NewTPMKeyProvider(devicePath, keyPaths string, opts *tpm.KeyOptions) (*TPMKeyProvider, error) {
	var paths []string
	for keyPath := range strings.SplitSeq(keyPaths, ",") {
		paths = append(paths, filepath.Clean(strings.TrimSpace(keyPath)))
	}

	device, err := tpm.OpenDevice(devicePath, opts)
	if err != nil {
		return nil, err
	}

	var signers []ssh.Signer
	for _, keyPath := range paths {
		if !exists(keyPath) {
			for _, name := range previousKeyBlobs[filepath.Base(keyPath)] {
				if oldPath := filepath.Join(filepath.Dir(keyPath), name); exists(oldPath) && !slices.Contains(paths, oldPath) {
					keyPath = oldPath
					break
				}
			}
		}

		signer, err := device.NewBlobSigner(keyPath)
		if err != nil {
			_ = device.Close()
			return nil, fmt.Errorf("%s: %w", keyPath, err)
		}
		signers = append(signers, signer)
	}

	return &TPMKeyProvider{device: device, signers: signers}, nil
}

func (p *TPMKeyProvider) Signers() []ssh.Signer {
	return p.signers
}

func (p *TPMKeyProvider) Close() error {
	return p.device.Close()
}
