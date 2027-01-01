package server

import (
	"fmt"
	"sync"
	"time"

	"github.com/hectorm/cardea/pkg/totp"
)

const (
	totpMaxAttempts     = 30
	totpAttemptRecovery = 2 * time.Hour
)

type totpVerifier struct {
	key          *totp.Key
	lastSteps    map[string]int64
	recoveryEnds map[string]time.Time
	mu           sync.Mutex
}

func newTOTPVerifier(key *totp.Key) *totpVerifier {
	return &totpVerifier{
		key:          key,
		lastSteps:    make(map[string]int64),
		recoveryEnds: make(map[string]time.Time),
	}
}

func (v *totpVerifier) verify(id, code string) error {
	if code == "" {
		return fmt.Errorf("empty code")
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	now := time.Now()
	step, err := v.key.Verify(id, code, now)
	if err == nil && step <= v.lastSteps[id] {
		return fmt.Errorf("code already used")
	}
	recovery := max(0, v.recoveryEnds[id].Sub(now)) + totpAttemptRecovery
	if recovery > totpMaxAttempts*totpAttemptRecovery {
		return fmt.Errorf("too many attempts")
	}
	if err != nil {
		v.recoveryEnds[id] = now.Add(recovery)
		return err
	}

	v.lastSteps[id] = step
	return nil
}
