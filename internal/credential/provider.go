package credential

import (
	"golang.org/x/crypto/ssh"
)

type Provider interface {
	Signers() []ssh.Signer

	Close() error
}
