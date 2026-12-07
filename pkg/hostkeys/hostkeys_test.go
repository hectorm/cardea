package hostkeys

import (
	"errors"
	"io"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestHostkeys(t *testing.T) {
	keyBlob := "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw=="
	key := "ecdsa-sha2-nistp384 " + keyBlob

	t.Run("parse_file", func(t *testing.T) {
		t.Run("valid", func(t *testing.T) {
			tests := []struct {
				name    string
				content string
				want    []KnownHost
			}{
				{name: "single_host", content: "[10.0.1.1]:22 " + key, want: []KnownHost{{Hosts: []string{"[10.0.1.1]:22"}}}},
				{name: "multiple_hosts", content: "[10.0.1.1]:22,[10.0.1.2]:22 " + key, want: []KnownHost{{Hosts: []string{"[10.0.1.1]:22", "[10.0.1.2]:22"}}}},
				{name: "cert_authority", content: "@cert-authority *.example.com " + key, want: []KnownHost{{Marker: "cert-authority", Hosts: []string{"*.example.com"}}}},
				{name: "revoked", content: "@revoked * " + key, want: []KnownHost{{Marker: "revoked", Hosts: []string{"*"}}}},
				{name: "comment", content: "[10.0.1.1]:22 " + key + " comment", want: []KnownHost{{Hosts: []string{"[10.0.1.1]:22"}, Comment: "comment"}}},
				{name: "multiple_lines", content: "# comment\n\n[10.0.1.1]:22 " + key + "\r\n[10.0.1.2]:22 " + key + "\n", want: []KnownHost{{Hosts: []string{"[10.0.1.1]:22"}}, {Hosts: []string{"[10.0.1.2]:22"}}}},
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					got, _, err := ParseFile([]byte(tt.content))
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
					if len(got) != len(tt.want) {
						t.Errorf("expected %d known hosts, got %d", len(tt.want), len(got))
						return
					}
					for i, kh := range got {
						expectedKH := tt.want[i]
						if kh.Marker != expectedKH.Marker {
							t.Errorf("expected marker %q for known host, got %q", expectedKH.Marker, kh.Marker)
							return
						}
						if !slices.Equal(kh.Hosts, expectedKH.Hosts) {
							t.Errorf("expected hosts %v for known host, got %v", expectedKH.Hosts, kh.Hosts)
							return
						}
						if keyAuth := string(ssh.MarshalAuthorizedKey(kh.Key)); keyAuth != key+"\n" {
							t.Errorf("expected key %q for known host, got %q", key+"\n", keyAuth)
							return
						}
						if kh.Comment != expectedKH.Comment {
							t.Errorf("expected comment %q for known host, got %q", expectedKH.Comment, kh.Comment)
							return
						}
					}
				})
			}
		})

		t.Run("ignored", func(t *testing.T) {
			tests := []struct {
				name    string
				content string
			}{
				{name: "empty_file", content: ``},
				{name: "whitespace_only", content: `   `},
				{name: "tabs_and_newlines", content: "\t\n\t\n"},
				{name: "comment_only", content: "# comment only\n# another comment"},
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					knownHosts, warnings, err := ParseFile([]byte(tt.content))
					if err != nil {
						t.Fatalf("ParseFile returned error: %v", err)
					}
					if len(warnings) != 0 {
						t.Errorf("expected no warnings, got %d", len(warnings))
					}
					if len(knownHosts) != 0 {
						t.Errorf("expected no known hosts, got %d", len(knownHosts))
					}
				})
			}
		})

		t.Run("invalid", func(t *testing.T) {
			tests := []struct {
				name    string
				content string
			}{
				{name: "missing_key_type", content: "[10.0.1.1]:22"},
				{name: "missing_key", content: "[10.0.1.1]:22 ecdsa-sha2-nistp384"},
				{name: "invalid_key", content: "[10.0.1.1]:22 ecdsa-sha2-nistp384 invalid"},
				{name: "truncated_key", content: "[10.0.1.1]:22 " + key[:len(key)-4]},
				{name: "key_type_mismatch", content: "[10.0.1.1]:22 ssh-ed25519 " + keyBlob},
				{name: "unknown_marker", content: "@revoke * " + key},
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					knownHosts, warnings, err := ParseFile([]byte(tt.content))
					if err != nil {
						t.Fatalf("ParseFile returned error: %v", err)
					}
					if len(warnings) == 0 {
						t.Error("expected warnings, got none")
					}
					if len(knownHosts) != 0 {
						t.Errorf("expected no known hosts, got %d", len(knownHosts))
					}
				})
			}
		})

		t.Run("warnings", func(t *testing.T) {
			knownHosts, warnings, err := ParseFile([]byte("[10.0.1.1]:22 " + key + "\n[10.0.1.2]:22 ecdsa-sha2-nistp384 invalid\n"))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(warnings) != 1 || warnings[0].Line != 2 {
				t.Errorf("expected 1 warning on line 2, got %v", warnings)
			}
			if len(knownHosts) != 1 {
				t.Errorf("expected 1 known host, got %d", len(knownHosts))
			}
		})
	})

	t.Run("parse_line", func(t *testing.T) {
		t.Run("valid", func(t *testing.T) {
			knownHost, err := ParseLine([]byte("@cert-authority *.example.com " + key + " comment"))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if knownHost.Marker != "cert-authority" {
				t.Errorf("marker = %q, want %q", knownHost.Marker, "cert-authority")
			}
			if !slices.Equal(knownHost.Hosts, []string{"*.example.com"}) {
				t.Errorf("hosts = %v, want %v", knownHost.Hosts, []string{"*.example.com"})
			}
			if knownHost.Key == nil {
				t.Error("expected public key, got nil")
			}
			if knownHost.Comment != "comment" {
				t.Errorf("comment = %q, want %q", knownHost.Comment, "comment")
			}
		})

		t.Run("ignored", func(t *testing.T) {
			_, err := ParseLine([]byte("# comment"))
			if !errors.Is(err, io.EOF) {
				t.Errorf("expected io.EOF, got %v", err)
			}
		})

		t.Run("invalid", func(t *testing.T) {
			_, err := ParseLine([]byte("@revoke * " + key))
			if err == nil {
				t.Error("expected error, got nil")
			}
		})
	})
}
