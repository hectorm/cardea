package server

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/hectorm/cardea/pkg/totp"
)

const (
	totpTestKey      = "v1:sha256:10:999999999:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	totpTestCode     = "0032840494"
	totpTestNextCode = "0954123838"
	totpWrongCode    = "9999999999"
)

func TestTOTPVerifier(t *testing.T) {
	key, err := totp.ParseKey(totpTestKey)
	if err != nil {
		t.Fatalf("failed to parse key: %v", err)
	}

	t.Run("verify", func(t *testing.T) {
		type step struct {
			wait    time.Duration
			id      string
			code    string
			times   int
			wantErr string
		}
		tests := []struct {
			name  string
			steps []step
		}{
			{
				name: "too_many_attempts",
				steps: []step{
					{id: "alice", code: totpWrongCode, times: 30, wantErr: "wrong code"},
					{id: "alice", code: totpTestCode, times: 1, wantErr: "too many attempts"},
					{id: "bob", code: totpWrongCode, times: 1, wantErr: "wrong code"},
					{wait: 2*time.Hour - 1, id: "alice", code: totpTestCode, times: 1, wantErr: "too many attempts"},
					{wait: 1, id: "alice", code: totpTestCode, times: 1},
				},
			},
			{
				name: "attempts_recover_one_by_one",
				steps: []step{
					{id: "alice", code: totpWrongCode, times: 30, wantErr: "wrong code"},
					{wait: 2 * time.Hour, id: "alice", code: totpWrongCode, times: 1, wantErr: "wrong code"},
					{id: "alice", code: totpWrongCode, times: 1, wantErr: "too many attempts"},
					{wait: 100 * time.Hour, id: "alice", code: totpWrongCode, times: 30, wantErr: "wrong code"},
					{id: "alice", code: totpWrongCode, times: 1, wantErr: "too many attempts"},
				},
			},
			{
				name: "right_code_keeps_attempts",
				steps: []step{
					{id: "alice", code: totpWrongCode, times: 29, wantErr: "wrong code"},
					{id: "alice", code: totpTestCode, times: 1},
					{id: "alice", code: totpWrongCode, times: 1, wantErr: "wrong code"},
					{id: "alice", code: totpWrongCode, times: 1, wantErr: "too many attempts"},
				},
			},
			{
				name: "empty_code_takes_no_attempts",
				steps: []step{
					{id: "alice", code: "", times: 30, wantErr: "empty code"},
					{id: "alice", code: totpTestCode, times: 1},
				},
			},
			{
				name: "used_code_takes_no_attempts",
				steps: []step{
					{id: "alice", code: totpTestCode, times: 1},
					{id: "alice", code: totpTestCode, times: 30, wantErr: "code already used"},
					{id: "alice", code: totpWrongCode, times: 1, wantErr: "wrong code"},
				},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					verifier := newTOTPVerifier(key)
					for i, s := range tt.steps {
						time.Sleep(s.wait)
						for range s.times {
							gotErr := ""
							if err := verifier.verify(s.id, s.code); err != nil {
								gotErr = err.Error()
							}
							if gotErr != s.wantErr {
								t.Errorf("step %d: error = %q, want %q", i, gotErr, s.wantErr)
							}
						}
					}
				})
			})
		}
	})
}
