package totp

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestTOTP(t *testing.T) {
	master := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

	t.Run("parse_key", func(t *testing.T) {
		tests := []struct {
			name  string
			value string
			ok    bool
		}{
			{name: "sha1", value: "v1:sha1:6:30:" + master, ok: true},
			{name: "sha224", value: "v1:sha224:6:30:" + master, ok: true},
			{name: "sha256", value: "v1:sha256:6:30:" + master, ok: true},
			{name: "sha384", value: "v1:sha384:6:30:" + master, ok: true},
			{name: "sha512", value: "v1:sha512:6:30:" + master, ok: true},
			{name: "sha3_224", value: "v1:sha3-224:6:30:" + master, ok: true},
			{name: "sha3_256", value: "v1:sha3-256:6:30:" + master, ok: true},
			{name: "sha3_384", value: "v1:sha3-384:6:30:" + master, ok: true},
			{name: "sha3_512", value: "v1:sha3-512:6:30:" + master, ok: true},
			{name: "digits_and_period_min", value: "v1:sha1:6:1:" + master, ok: true},
			{name: "digits_and_period_max", value: "v1:sha1:10:999999999:" + master, ok: true},
			{name: "empty", value: ""},
			{name: "missing_parameters", value: master},
			{name: "unknown_version", value: "v2:sha1:6:30:" + master},
			{name: "unknown_algorithm", value: "v1:md5:6:30:" + master},
			{name: "digits_too_few", value: "v1:sha1:5:30:" + master},
			{name: "digits_too_many", value: "v1:sha1:11:30:" + master},
			{name: "period_zero", value: "v1:sha1:6:0:" + master},
			{name: "period_too_long", value: "v1:sha1:6:1000000000:" + master},
			{name: "key_too_short", value: "v1:sha1:6:30:" + master[2:]},
			{name: "key_too_long", value: "v1:sha1:6:30:" + master + "20"},
			{name: "key_upper_case", value: "v1:sha1:6:30:" + strings.ToUpper(master)},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				_, err := ParseKey(tt.value)
				if tt.ok && err != nil {
					t.Errorf("expected valid key, got error: %v", err)
				}
				if !tt.ok && err == nil {
					t.Error("expected error, got nil")
				}
			})
		}
	})

	t.Run("code", func(t *testing.T) {
		tests := []struct {
			time   int64
			sha1   string
			sha256 string
			sha512 string
		}{
			{time: 59, sha1: "94287082", sha256: "46119246", sha512: "90693936"},
			{time: 1111111109, sha1: "07081804", sha256: "68084774", sha512: "25091201"},
			{time: 1111111111, sha1: "14050471", sha256: "67062674", sha512: "99943326"},
			{time: 1234567890, sha1: "89005924", sha256: "91819424", sha512: "93441116"},
			{time: 2000000000, sha1: "69279037", sha256: "90698825", sha512: "38618901"},
			{time: 20000000000, sha1: "65353130", sha256: "77737706", sha512: "47863826"},
		}

		for _, tt := range tests {
			for algorithm, want := range map[string]string{"sha1": tt.sha1, "sha256": tt.sha256, "sha512": tt.sha512} {
				t.Run(fmt.Sprintf("%s_%d", algorithm, tt.time), func(t *testing.T) {
					key, err := ParseKey("v1:" + algorithm + ":8:30:" + master)
					if err != nil {
						t.Fatalf("failed to parse key: %v", err)
					}
					secret := strings.Repeat("1234567890", 7)[:hashes[algorithm]().Size()]
					if got := key.code([]byte(secret), tt.time/30); got != want {
						t.Errorf("expected code %q, got %q", want, got)
					}
				})
			}
		}
	})

	t.Run("verify", func(t *testing.T) {
		tests := []struct {
			name   string
			params string
			code   string
			time   time.Time
			step   int64
			ok     bool
		}{
			{name: "sha1", params: "sha1:6:30", code: "942183", time: time.Unix(59, 0), step: 1, ok: true},
			{name: "sha224", params: "sha224:6:30", code: "855344", time: time.Unix(59, 0), step: 1, ok: true},
			{name: "sha384", params: "sha384:6:30", code: "401605", time: time.Unix(59, 0), step: 1, ok: true},
			{name: "sha3_224", params: "sha3-224:6:30", code: "240352", time: time.Unix(59, 0), step: 1, ok: true},
			{name: "sha3_256", params: "sha3-256:6:30", code: "055567", time: time.Unix(59, 0), step: 1, ok: true},
			{name: "sha3_384", params: "sha3-384:6:30", code: "781778", time: time.Unix(59, 0), step: 1, ok: true},
			{name: "sha3_512", params: "sha3-512:6:30", code: "326536", time: time.Unix(59, 0), step: 1, ok: true},
			{name: "too_early", params: "sha256:10:30", code: "0780128412", time: time.Unix(1111111108*30-1, 0), ok: false},
			{name: "next_step", params: "sha256:10:30", code: "0780128412", time: time.Unix(1111111108*30, 0), step: 1111111109, ok: true},
			{name: "previous_step", params: "sha256:10:30", code: "0780128412", time: time.Unix(1111111111*30-1, 0), step: 1111111109, ok: true},
			{name: "too_late", params: "sha256:10:30", code: "0780128412", time: time.Unix(1111111111*30, 0), ok: false},
			{name: "same_code_in_two_steps", params: "sha256:6:30", code: "940936", time: time.Unix(33527549*30, 0), step: 33527550, ok: true},
			{name: "missing_leading_zero", params: "sha256:10:30", code: "780128412", time: time.Unix(1111111109*30, 0), ok: false},
			{name: "empty", params: "sha256:10:30", code: "", time: time.Unix(1111111109*30, 0), ok: false},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				key, err := ParseKey("v1:" + tt.params + ":" + master)
				if err != nil {
					t.Fatalf("failed to parse key: %v", err)
				}
				step, err := key.Verify("alice", tt.code, tt.time)
				if step != tt.step || (err == nil) != tt.ok {
					t.Errorf("expected step %d and valid code %t, got step %d and error: %v", tt.step, tt.ok, step, err)
				}
			})
		}
	})

	t.Run("uri", func(t *testing.T) {
		key, err := ParseKey("v1:sha256:8:60:" + master)
		if err != nil {
			t.Fatalf("failed to parse key: %v", err)
		}
		uri, err := key.URI("alice@example.com")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if want := "otpauth://totp/Cardea:alice@example.com?secret=NH6RQWF4BWMRFGZ6CRILSNV37RWRAIC6&issuer=Cardea&algorithm=SHA256&digits=8&period=60"; uri != want {
			t.Errorf("expected URI %q, got %q", want, uri)
		}
	})
}
