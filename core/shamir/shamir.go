// SPDX-License-Identifier: Apache-2.0

// Package shamir implements Shamir's secret sharing over GF(2^8), used to
// divide each LinTune root key among custodians so that a quorum of them is
// needed to use it.
package shamir

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// The field is GF(2^8) with the AES reduction polynomial x^8+x^4+x^3+x+1.
var expTable, logTable [256]byte

func init() {
	x := byte(1)
	for i := 0; i < 255; i++ {
		expTable[i] = x
		logTable[x] = byte(i)
		x = mulNoTable(x, 3)
	}
	expTable[255] = expTable[0]
}

func mulNoTable(a, b byte) byte {
	var p byte
	for b > 0 {
		if b&1 == 1 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

func mul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return expTable[(int(logTable[a])+int(logTable[b]))%255]
}

func div(a, b byte) byte {
	if b == 0 {
		panic("shamir: division by zero")
	}
	if a == 0 {
		return 0
	}
	return expTable[(int(logTable[a])-int(logTable[b])+255)%255]
}

// Share is one custodian's share of a secret.
type Share struct {
	SetID     string // identifies the secret the share belongs to
	Index     byte   // x coordinate, 1..255
	Threshold int
	Value     []byte
}

// Split divides secret into n shares, any threshold of which reconstruct it.
func Split(secret []byte, n, threshold int, setID string) ([]Share, error) {
	if threshold < 2 || threshold > n || n > 255 {
		return nil, errors.New("shamir: need 2 <= threshold <= n <= 255")
	}
	if len(secret) == 0 {
		return nil, errors.New("shamir: empty secret")
	}
	coeffs := make([][]byte, len(secret))
	for i, s := range secret {
		c := make([]byte, threshold)
		c[0] = s
		if _, err := rand.Read(c[1:]); err != nil {
			return nil, err
		}
		coeffs[i] = c
	}
	shares := make([]Share, n)
	for j := 0; j < n; j++ {
		x := byte(j + 1)
		v := make([]byte, len(secret))
		for i := range secret {
			// Horner's method
			var y byte
			for k := threshold - 1; k >= 0; k-- {
				y = mul(y, x) ^ coeffs[i][k]
			}
			v[i] = y
		}
		shares[j] = Share{SetID: setID, Index: x, Threshold: threshold, Value: v}
	}
	for i := range coeffs {
		for k := range coeffs[i] {
			coeffs[i][k] = 0
		}
	}
	return shares, nil
}

// Combine reconstructs a secret from at least the threshold number of shares.
func Combine(shares []Share) ([]byte, error) {
	if len(shares) == 0 {
		return nil, errors.New("shamir: no shares")
	}
	first := shares[0]
	if len(shares) < first.Threshold {
		return nil, fmt.Errorf("shamir: %d shares given, %d needed", len(shares), first.Threshold)
	}
	seen := map[byte]bool{}
	for _, s := range shares {
		if s.SetID != first.SetID || s.Threshold != first.Threshold || len(s.Value) != len(first.Value) {
			return nil, errors.New("shamir: shares belong to different secrets")
		}
		if s.Index == 0 || seen[s.Index] {
			return nil, errors.New("shamir: duplicate or invalid share index")
		}
		seen[s.Index] = true
	}
	use := shares[:first.Threshold]
	secret := make([]byte, len(first.Value))
	for i := range secret {
		var acc byte
		for j, sj := range use {
			// Lagrange basis polynomial evaluated at 0
			num, den := byte(1), byte(1)
			for m, sm := range use {
				if m == j {
					continue
				}
				num = mul(num, sm.Index)
				den = mul(den, sm.Index^sj.Index)
			}
			acc ^= mul(sj.Value[i], div(num, den))
		}
		secret[i] = acc
	}
	return secret, nil
}

// Encode renders a share as a single line of text with a checksum, suitable
// for writing to a custodian's file or hardware token.
func (s Share) Encode() string {
	body := fmt.Sprintf("lintune-share-v1:%s:%d:%d:%s", s.SetID, s.Index, s.Threshold, hex.EncodeToString(s.Value))
	sum := sha256.Sum256([]byte(body))
	return body + ":" + hex.EncodeToString(sum[:4])
}

// Decode parses a share written by Encode and checks its checksum.
func Decode(line string) (Share, error) {
	line = strings.TrimSpace(line)
	i := strings.LastIndexByte(line, ':')
	if i < 0 {
		return Share{}, errors.New("shamir: malformed share")
	}
	body, check := line[:i], line[i+1:]
	sum := sha256.Sum256([]byte(body))
	if hex.EncodeToString(sum[:4]) != check {
		return Share{}, errors.New("shamir: share checksum does not match; the share is damaged or mistyped")
	}
	parts := strings.Split(body, ":")
	if len(parts) != 5 || parts[0] != "lintune-share-v1" {
		return Share{}, errors.New("shamir: malformed share")
	}
	idx, err := strconv.Atoi(parts[2])
	if err != nil || idx < 1 || idx > 255 {
		return Share{}, errors.New("shamir: bad share index")
	}
	th, err := strconv.Atoi(parts[3])
	if err != nil || th < 2 {
		return Share{}, errors.New("shamir: bad threshold")
	}
	v, err := hex.DecodeString(parts[4])
	if err != nil {
		return Share{}, errors.New("shamir: bad share value")
	}
	return Share{SetID: parts[1], Index: byte(idx), Threshold: th, Value: v}, nil
}
