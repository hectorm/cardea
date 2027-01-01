package totp

import (
	"crypto/fips140"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 - RFC 6238 defines codes with HMAC-SHA1
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	keyRegex = regexp.MustCompile(`^v1:(sha1|sha224|sha256|sha384|sha512|sha3-224|sha3-256|sha3-384|sha3-512):([6-9]|10):([1-9][0-9]{0,8}):([0-9a-f]{64})$`)
	hashes   = map[string]func() hash.Hash{
		"sha1":     sha1.New,
		"sha224":   sha256.New224,
		"sha256":   sha256.New,
		"sha384":   sha512.New384,
		"sha512":   sha512.New,
		"sha3-224": func() hash.Hash { return sha3.New224() },
		"sha3-256": func() hash.Hash { return sha3.New256() },
		"sha3-384": func() hash.Hash { return sha3.New384() },
		"sha3-512": func() hash.Hash { return sha3.New512() },
	}
)

type Key struct {
	algorithm string
	digits    int
	period    int64
	master    []byte
}

func ParseKey(s string) (*Key, error) {
	fields := keyRegex.FindStringSubmatch(s)
	if fields == nil {
		return nil, fmt.Errorf("expected v1:<sha1|sha224|sha256|sha384|sha512|sha3-224|sha3-256|sha3-384|sha3-512>:<6-10 digits>:<period in seconds>:<64 lowercase hexadecimal characters>")
	}
	if fields[1] == "sha1" && fips140.Enforced() {
		return nil, fmt.Errorf("sha1 is not allowed in FIPS 140-only mode")
	}

	digits, err := strconv.Atoi(fields[2])
	if err != nil {
		return nil, err
	}
	period, err := strconv.ParseInt(fields[3], 10, 64)
	if err != nil {
		return nil, err
	}
	master, err := hex.DecodeString(fields[4])
	if err != nil {
		return nil, err
	}
	return &Key{algorithm: fields[1], digits: digits, period: period, master: master}, nil
}

func (k *Key) Verify(id, code string, t time.Time) (int64, error) {
	secret, err := k.secret(id)
	if err != nil {
		return 0, err
	}

	current := t.Unix() / k.period
	for step := current + 1; step >= current-1; step-- {
		if hmac.Equal([]byte(k.code(secret, step)), []byte(code)) {
			return step, nil
		}
	}
	return 0, fmt.Errorf("wrong code")
}

func (k *Key) URI(id string) (string, error) {
	secret, err := k.secret(id)
	if err != nil {
		return "", err
	}

	return fmt.Sprintf("otpauth://totp/Cardea:%s?secret=%s&issuer=Cardea&algorithm=%s&digits=%d&period=%d",
		url.PathEscape(id), base32.StdEncoding.EncodeToString(secret), strings.ToUpper(k.algorithm), k.digits, k.period), nil
}

func (k *Key) secret(id string) ([]byte, error) {
	return hkdf.Key(sha256.New, k.master, nil, "cardea totp v1:"+id, 20)
}

func (k *Key) code(secret []byte, step int64) string {
	mac := hmac.New(hashes[k.algorithm], secret)
	_ = binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0xf
	value := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	return fmt.Sprintf("%010d", value)[10-k.digits:]
}
