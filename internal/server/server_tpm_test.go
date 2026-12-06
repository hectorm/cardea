//go:build (linux || windows) && cgo

package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/ssh"

	"github.com/hectorm/cardea/internal/credential"
	"github.com/hectorm/cardea/internal/server/mock"
	"github.com/hectorm/cardea/internal/tpm"
)

type simulatorTransport struct {
	transport.TPMCloser
	failCommand  tpm2.TPMCC
	responseCode tpm2.TPMRC
}

func (s *simulatorTransport) Send(input []byte) ([]byte, error) {
	if s.failCommand != 0 {
		header, err := tpm2.Unmarshal[tpm2.TPMCmdHeader](input)
		if err != nil {
			return nil, err
		}
		if header.CommandCode == s.failCommand {
			s.failCommand = 0
			return tpm2.Marshal(tpm2.TPMRspHeader{
				Tag:          tpm2.TPMSTNoSessions,
				Length:       10,
				ResponseCode: s.responseCode,
			}), nil
		}
	}
	return s.TPMCloser.Send(input)
}

func simulatorOpener(failCommand tpm2.TPMCC, responseCode tpm2.TPMRC) tpm.Opener {
	return func(_ string) (transport.TPMCloser, error) {
		sim, err := simulator.GetWithFixedSeedInsecure(1)
		if err != nil {
			return nil, err
		}
		return &simulatorTransport{
			TPMCloser:    transport.FromReadWriteCloser(sim),
			failCommand:  failCommand,
			responseCode: responseCode,
		}, nil
	}
}

func TestBastionSSHServerTPM(t *testing.T) {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))

	opener := simulatorOpener(0, tpm2.TPMRCSuccess)

	t.Run("credential_providers", func(t *testing.T) {
		t.Run("tpm", func(t *testing.T) {
			t.Run("blob_serialization", func(t *testing.T) {
				original := &tpm.KeyBlob{}

				serialized, err := original.Marshal()
				if err != nil {
					t.Errorf("failed to marshal key blob: %v", err)
					return
				}

				restored, err := tpm.UnmarshalKeyBlob(serialized)
				if err != nil {
					t.Errorf("failed to unmarshal key blob: %v", err)
					return
				}

				reserialized, err := restored.Marshal()
				if err != nil {
					t.Errorf("failed to re-marshal key blob: %v", err)
					return
				}

				if !bytes.Equal(serialized, reserialized) {
					t.Error("round-trip serialization mismatch")
					return
				}

				for _, data := range [][]byte{
					{},
					{0x01, 0x02},
					[]byte("XXXX\x00\x01"),
					[]byte("CTK\x00\x00\x63"),
					[]byte("CTK\x00\x00\x01\x00\x10"),
				} {
					if _, err := tpm.UnmarshalKeyBlob(data); err == nil {
						t.Errorf("expected unmarshal to fail for data %x", data)
					}
				}
			})

			t.Run("blob_signer_operations", func(t *testing.T) {
				openerCalled := false
				keyOpts := &tpm.KeyOptions{
					KeyAuth: []byte("test-auth"),
					Opener: func(path string) (transport.TPMCloser, error) {
						openerCalled = true
						return opener(path)
					},
				}
				device, err := tpm.OpenDevice("simulator", keyOpts)
				if err != nil {
					t.Errorf("failed to open device: %v", err)
					return
				}
				defer func() { _ = device.Close() }()
				if !openerCalled {
					t.Error("expected custom opener to be called")
					return
				}

				corruptedPath := filepath.Join(t.TempDir(), "corrupted.blob")
				_ = os.WriteFile(corruptedPath, []byte("CTK\x00\x00\x01corrupted"), 0o600)
				if _, err := device.NewBlobSigner(corruptedPath); err == nil {
					t.Error("expected NewBlobSigner with corrupted blob to fail")
				}

				blobPath := filepath.Join(t.TempDir(), "test.blob")
				signer, err := device.NewBlobSigner(blobPath)
				if err != nil {
					t.Errorf("failed to create blob signer: %v", err)
					return
				}
				defer func() { _ = signer.Close() }()

				sig, err := signer.Sign(nil, []byte("test data"))
				if err != nil {
					t.Errorf("failed to sign data: %v", err)
					return
				}
				if sig.Format != ssh.KeyAlgoECDSA384 || len(sig.Blob) == 0 {
					t.Errorf("unexpected signature: format=%q, blob_len=%d", sig.Format, len(sig.Blob))
					return
				}

				if _, err := signer.Sign(nil, []byte("more data")); err != nil {
					t.Errorf("failed to sign data second time: %v", err)
					return
				}

				publicKey := marshalAuthorizedKey(signer.PublicKey())

				_ = signer.Close()
				if _, err := signer.Sign(nil, []byte("x")); err == nil || !strings.Contains(err.Error(), "closed") {
					t.Error("expected sign after close to fail with 'closed' error")
					return
				}

				if err := signer.Close(); err != nil {
					t.Errorf("expected double close to succeed: %v", err)
					return
				}

				_ = device.Close()
				keyOpts.Opener = simulatorOpener(tpm2.TPMCCTestParms, tpm2.TPMRCFailure)
				reloadedDevice, err := tpm.OpenDevice("simulator", keyOpts)
				if err != nil {
					t.Errorf("failed to reopen device: %v", err)
					return
				}
				defer func() { _ = reloadedDevice.Close() }()
				reloaded, err := reloadedDevice.NewBlobSigner(blobPath)
				if err != nil {
					t.Errorf("failed to reload blob signer from existing blob: %v", err)
					return
				}
				defer func() { _ = reloaded.Close() }()
				if reloadedKey := marshalAuthorizedKey(reloaded.PublicKey()); reloadedKey != publicKey {
					t.Errorf("expected reloaded public key %q, got %q", publicKey, reloadedKey)
					return
				}
			})

			t.Run("key_curve", func(t *testing.T) {
				const rcParameter1 tpm2.TPMRC = 0x140 // TPM_RC_P | TPM_RC_1

				tests := []struct {
					name         string
					failCommand  tpm2.TPMCC
					responseCode tpm2.TPMRC
					wantKeyType  string
				}{
					{name: "unsupported_curve", failCommand: tpm2.TPMCCTestParms, responseCode: tpm2.TPMRCCurve | rcParameter1, wantKeyType: ssh.KeyAlgoECDSA256},
					{name: "unsupported_hash", failCommand: tpm2.TPMCCTestParms, responseCode: tpm2.TPMRCHash | rcParameter1, wantKeyType: ssh.KeyAlgoECDSA256},
					{name: "unsupported_scheme", failCommand: tpm2.TPMCCTestParms, responseCode: tpm2.TPMRCScheme | rcParameter1, wantKeyType: ssh.KeyAlgoECDSA256},
					{name: "device_failure", failCommand: tpm2.TPMCCTestParms, responseCode: tpm2.TPMRCFailure},
					{name: "authorization_failure", failCommand: tpm2.TPMCCCreate, responseCode: tpm2.TPMRCBadAuth},
					{name: "signing_failure", failCommand: tpm2.TPMCCSign, responseCode: tpm2.TPMRCScheme},
				}

				for _, tt := range tests {
					t.Run(tt.name, func(t *testing.T) {
						blobPath := filepath.Join(t.TempDir(), "test.blob")
						keyOpts := &tpm.KeyOptions{
							Opener: simulatorOpener(tt.failCommand, tt.responseCode),
						}
						device, err := tpm.OpenDevice("simulator", keyOpts)
						if err != nil {
							t.Errorf("failed to open device: %v", err)
							return
						}
						defer func() { _ = device.Close() }()
						signer, err := device.NewBlobSigner(blobPath)
						if tt.wantKeyType == "" {
							if !errors.Is(err, tt.responseCode) {
								t.Errorf("expected %v, got %v", tt.responseCode, err)
							}
							if _, err := os.Stat(blobPath); !os.IsNotExist(err) {
								t.Errorf("expected no key blob after provisioning failed, got %v", err)
							}
							return
						}
						if err != nil {
							t.Errorf("failed to create blob signer: %v", err)
							return
						}
						if got := signer.PublicKey().Type(); got != tt.wantKeyType {
							t.Errorf("unexpected key type: got %q, want %q", got, tt.wantKeyType)
						}
					})
				}
			})

			t.Run("provider", func(t *testing.T) {
				blobPath := filepath.Join(t.TempDir(), "test.blob")
				keyOpts := &tpm.KeyOptions{
					KeyAuth: []byte("test-auth"),
					Opener:  opener,
				}
				provider, err := credential.NewTPMKeyProvider("simulator", blobPath, keyOpts)
				if err != nil {
					t.Errorf("failed to create key provider: %v", err)
					return
				}
				defer func() { _ = provider.Close() }()

				publicKey := provider.Signers()[0].PublicKey()
				if publicKey == nil || publicKey.Type() != ssh.KeyAlgoECDSA384 {
					t.Errorf("unexpected public key: %v", publicKey)
					return
				}

				bastionPubKeyStr := marshalAuthorizedKey(publicKey)
				mockSrv, err := setupMockServer(t, mock.WithPublicKeyCallback(func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
					if marshalAuthorizedKey(key) == bastionPubKeyStr {
						return &ssh.Permissions{}, nil
					}
					return nil, fmt.Errorf("denied")
				}))
				if err != nil {
					t.Errorf("failed to setup mock server: %v", err)
					return
				}
				mockAddr := mockSrv.Address()
				mockAuthorizedKeyStr := marshalAuthorizedKey(mockSrv.Signer().PublicKey())

				cli, cliPublicKey, err := setupClient(t)
				if err != nil {
					t.Errorf("failed to setup client: %v", err)
					return
				}
				cli.User = fmt.Sprintf("alice@%s", mockAddr)
				cliAuthorizedKeyStr := marshalAuthorizedKey(cliPublicKey)

				bastionSrv, err := setupBastionServer(t,
					fmt.Sprintf(`permitconnect="alice@%s" %s`, mockAddr, cliAuthorizedKeyStr),
					fmt.Sprintf("%s %s", mockAddr, mockAuthorizedKeyStr),
					WithCredentialProvider(provider),
				)
				if err != nil {
					t.Errorf("failed to setup bastion server: %v", err)
					return
				}

				bastionConn, err := connectToServer(t, cli, bastionSrv)
				if err != nil {
					t.Errorf("failed to connect to server: %v", err)
					return
				}

				session, err := bastionConn.NewSession()
				if err != nil {
					t.Errorf("failed to create session: %v", err)
					return
				}
				defer func() { _ = session.Close() }()

				if output, err := session.Output("echo Hello, World!"); err != nil {
					t.Errorf("failed to execute command: %v", err)
					return
				} else if expectedOutput := "Hello, World!\r\n"; string(output) != expectedOutput {
					t.Errorf("unexpected output: got %q, want %q", string(output), expectedOutput)
					return
				}
			})

			t.Run("existing_with_previous_name", func(t *testing.T) {
				blobPath := filepath.Join(t.TempDir(), "tpm_key.blob")
				keyOpts := &tpm.KeyOptions{Opener: simulatorOpener(tpm2.TPMCCTestParms, tpm2.TPMRCCurve)}
				provider, err := credential.NewTPMKeyProvider("simulator", blobPath, keyOpts)
				if err != nil {
					t.Errorf("failed to create key provider: %v", err)
					return
				}
				expectedKey := marshalAuthorizedKey(provider.Signers()[0].PublicKey())
				_ = provider.Close()

				keyOpts.Opener = opener

				t.Run("not_listed", func(t *testing.T) {
					provider, err := credential.NewTPMKeyProvider("simulator", filepath.Join(filepath.Dir(blobPath), "tpm_key_ecdsa.blob"), keyOpts)
					if err != nil {
						t.Errorf("failed to create key provider with existing key blob: %v", err)
						return
					}
					defer func() { _ = provider.Close() }()

					if got, want := marshalAuthorizedKey(provider.Signers()[0].PublicKey()), expectedKey; got != want {
						t.Errorf("unexpected host key: got %q, want %q", got, want)
						return
					}
				})

				t.Run("listed", func(t *testing.T) {
					provider, err := credential.NewTPMKeyProvider("simulator", blobPath+","+filepath.Join(filepath.Dir(blobPath), "tpm_key_ecdsa.blob"), keyOpts)
					if err != nil {
						t.Errorf("failed to create key provider with existing key blob: %v", err)
						return
					}
					defer func() { _ = provider.Close() }()

					if got, want := provider.Signers()[1].PublicKey().Type(), ssh.KeyAlgoECDSA384; got != want {
						t.Errorf("unexpected host key type: got %q, want %q", got, want)
						return
					}
				})
			})
		})
	})
}
