package credential

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/hectorm/cardea/internal/utils/disk"
)

var _ Provider = (*FileKeyProvider)(nil)

type FileKeyProvider struct {
	signers []ssh.Signer
}

// Key files of previous versions
var previousKeyFiles = map[string][]string{
	"private_key_ecdsa": {"private_key"},
}

func NewFileKeyProvider(keyPaths, passphrase string) (*FileKeyProvider, error) {
	var paths []string
	for keyPath := range strings.SplitSeq(keyPaths, ",") {
		paths = append(paths, filepath.Clean(strings.TrimSpace(keyPath)))
	}

	var signers []ssh.Signer
	for _, keyPath := range paths {
		if !exists(keyPath) {
			for _, name := range previousKeyFiles[filepath.Base(keyPath)] {
				if oldPath := filepath.Join(filepath.Dir(keyPath), name); exists(oldPath) && !slices.Contains(paths, oldPath) {
					keyPath = oldPath
					break
				}
			}
		}

		if !exists(keyPath) {
			if err := createKey(keyPath, passphrase); err != nil {
				if len(signers) > 0 {
					slog.Warn("private key not created", "file", keyPath, "error", err)
					continue
				}
				return nil, fmt.Errorf("%s: %w", keyPath, err)
			}
		}

		signer, err := loadKey(keyPath, passphrase)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", keyPath, err)
		}
		signers = append(signers, signer)
	}

	if len(signers) == 0 {
		return nil, errors.New("no private key file")
	}

	return &FileKeyProvider{signers: signers}, nil
}

func (p *FileKeyProvider) Signers() []ssh.Signer {
	return p.signers
}

func (p *FileKeyProvider) Close() error {
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return !os.IsNotExist(err)
}

func createKey(keyPath, passphrase string) error {
	var privateKey crypto.PrivateKey
	var err error
	switch {
	case strings.HasSuffix(keyPath, "_mldsa44_ed25519"):
		privateKey, err = ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	case strings.HasSuffix(keyPath, "_ed25519"):
		_, privateKey, err = ed25519.GenerateKey(rand.Reader)
	case strings.HasSuffix(keyPath, "_rsa"):
		privateKey, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		privateKey, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	}
	if err != nil {
		return err
	}

	var pemBlock *pem.Block
	if passphrase != "" {
		pemBlock, err = ssh.MarshalPrivateKeyWithPassphrase(privateKey, "", []byte(passphrase))
	} else {
		pemBlock, err = ssh.MarshalPrivateKey(privateKey, "")
	}
	if err != nil {
		return err
	}

	// Another replica may have created the file
	if err := disk.CreateFile(keyPath, pem.EncodeToMemory(pemBlock), 0600); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}

	return nil
}

func loadKey(keyPath, passphrase string) (ssh.Signer, error) {
	pemBytes, err := disk.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}

	if passphrase != "" {
		return ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(passphrase))
	}
	return ssh.ParsePrivateKey(pemBytes)
}
