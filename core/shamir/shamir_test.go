// SPDX-License-Identifier: Apache-2.0

package shamir

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestSplitCombine(t *testing.T) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	shares, err := Split(secret, 5, 3, "set1")
	if err != nil {
		t.Fatal(err)
	}
	combos := [][]int{{0, 1, 2}, {0, 2, 4}, {4, 3, 1}, {1, 2, 3, 4}}
	for _, c := range combos {
		var sub []Share
		for _, i := range c {
			// round-trip through text encoding
			d, err := Decode(shares[i].Encode())
			if err != nil {
				t.Fatal(err)
			}
			sub = append(sub, d)
		}
		got, err := Combine(sub)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, secret) {
			t.Fatalf("combination %v did not reconstruct the secret", c)
		}
	}
}

func TestTooFewShares(t *testing.T) {
	shares, _ := Split([]byte("secret material"), 5, 3, "s")
	if _, err := Combine(shares[:2]); err == nil {
		t.Fatal("expected failure with fewer than threshold shares")
	}
}

func TestDamagedShareIsDetected(t *testing.T) {
	shares, _ := Split([]byte("secret material"), 3, 2, "s")
	line := []byte(shares[0].Encode())
	line[30] ^= 1
	if _, err := Decode(string(line)); err == nil {
		t.Fatal("expected checksum failure")
	}
}

func TestMixedSetsRejected(t *testing.T) {
	a, _ := Split([]byte("aaaa"), 3, 2, "a")
	b, _ := Split([]byte("bbbb"), 3, 2, "b")
	if _, err := Combine([]Share{a[0], b[1]}); err == nil {
		t.Fatal("expected rejection of shares from different secrets")
	}
}
