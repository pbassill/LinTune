// SPDX-License-Identifier: Apache-2.0

// Package protocol defines the signed messages exchanged between the LinTune
// signing service, the server and the agent. Every message that can cause a
// change on a managed system is an Envelope: a payload, delivered byte for
// byte as it was signed, together with an Ed25519 signature over that payload
// and the message type.
package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Message types. The type is bound into every signature, so a signature made
// for one kind of message can never be presented as another.
const (
	TypeKeyCert  = "lintune.keycert.v1"
	TypeTrust    = "lintune.trust.v1"
	TypeManifest = "lintune.manifest.v1"
)

// signingContext is prefixed to every signed message so that LinTune
// signatures cannot be confused with signatures made by any other system that
// might hold the same key.
const signingContext = "LinTune signed message v1"

// Envelope carries a signed payload.
type Envelope struct {
	Type      string `json:"type"`
	KeyID     string `json:"key_id"`
	Payload   string `json:"payload"`   // standard base64 of the exact signed bytes
	Signature string `json:"signature"` // standard base64 Ed25519 signature
}

// ErrBadSignature is returned when a signature does not verify.
var ErrBadSignature = errors.New("protocol: signature does not verify")

// KeyID returns the identifier of an Ed25519 public key: the first 16 bytes of
// its SHA-256 digest, in lower-case hexadecimal.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

// Fingerprint returns the full SHA-256 fingerprint of an Ed25519 public key in
// lower-case hexadecimal. Root keys are pinned by fingerprint.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

func signedBytes(msgType string, payload []byte) []byte {
	b := make([]byte, 0, len(signingContext)+len(msgType)+len(payload)+2)
	b = append(b, signingContext...)
	b = append(b, 0)
	b = append(b, msgType...)
	b = append(b, 0)
	b = append(b, payload...)
	return b
}

// Sign marshals v as JSON and signs it as a message of the given type.
func Sign(msgType string, v any, key ed25519.PrivateKey) (*Envelope, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("protocol: marshal payload: %w", err)
	}
	return SignBytes(msgType, payload, key), nil
}

// SignBytes signs an exact payload as a message of the given type.
func SignBytes(msgType string, payload []byte, key ed25519.PrivateKey) *Envelope {
	pub := key.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(key, signedBytes(msgType, payload))
	return &Envelope{
		Type:      msgType,
		KeyID:     KeyID(pub),
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
}

// Verify checks the envelope's signature with pub and that it carries the
// expected type, and returns the exact payload bytes.
func (e *Envelope) Verify(expectedType string, pub ed25519.PublicKey) ([]byte, error) {
	if e == nil {
		return nil, errors.New("protocol: nil envelope")
	}
	if e.Type != expectedType {
		return nil, fmt.Errorf("protocol: envelope type %q, expected %q", e.Type, expectedType)
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("protocol: invalid public key")
	}
	if e.KeyID != KeyID(pub) {
		return nil, fmt.Errorf("protocol: envelope signed by key %s, not %s", e.KeyID, KeyID(pub))
	}
	payload, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return nil, fmt.Errorf("protocol: payload encoding: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(e.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("protocol: malformed signature")
	}
	if !ed25519.Verify(pub, signedBytes(e.Type, payload), sig) {
		return nil, ErrBadSignature
	}
	return payload, nil
}

// PayloadDigest returns the SHA-256 of the envelope's payload in hexadecimal,
// for logs. It does not verify anything.
func (e *Envelope) PayloadDigest() string {
	payload, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// DecodePublicKey decodes a standard base64 Ed25519 public key.
func DecodePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("protocol: public key encoding: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, errors.New("protocol: public key has wrong length")
	}
	return ed25519.PublicKey(b), nil
}

// EncodePublicKey encodes an Ed25519 public key as standard base64.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}
