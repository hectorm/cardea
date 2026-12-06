//go:build !linux && !windows

package tpm

import "fmt"

type Device struct{}

func OpenDevice(devicePath string, opts *KeyOptions) (*Device, error) {
	return nil, fmt.Errorf("tpm is not supported on this platform")
}

func (d *Device) NewBlobSigner(blobPath string) (Signer, error) {
	return nil, fmt.Errorf("tpm is not supported on this platform")
}

func (d *Device) Close() error {
	return nil
}
