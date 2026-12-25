// Package crypto seals the secrets the panel stores and mints the tokens the
// clients present. The master key never leaves the environment: the database
// holds only ciphertext, so a dump alone does not hand out working tunnels.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// SealedPrefix marks a value produced by Seal. Anything else is rejected, so a
// plaintext secret accidentally written by hand cannot be read back as one.
const SealedPrefix = "v1"

// Keyring seals with the active key and opens with any key it knows, which is
// what makes rotation possible: add a key, re-seal, drop the old one.
type Keyring struct {
	active string
	aeads  map[string]cipher.AEAD
}

// NewKeyring builds a keyring from "id:base64key" pairs. The first pair is the
// active one.
func NewKeyring(pairs ...string) (*Keyring, error) {
	if len(pairs) == 0 {
		return nil, fmt.Errorf("no encryption key configured")
	}
	k := &Keyring{aeads: make(map[string]cipher.AEAD, len(pairs))}
	for i, pair := range pairs {
		id, encoded, ok := strings.Cut(strings.TrimSpace(pair), ":")
		if !ok || id == "" {
			return nil, fmt.Errorf("encryption key %d is not id:base64", i)
		}
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("encryption key %q: %w", id, err)
		}
		if len(raw) != 32 {
			return nil, fmt.Errorf("encryption key %q must be 32 bytes, got %d", id, len(raw))
		}
		block, err := aes.NewCipher(raw)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		if _, dup := k.aeads[id]; dup {
			return nil, fmt.Errorf("encryption key %q is declared twice", id)
		}
		k.aeads[id] = aead
		if i == 0 {
			k.active = id
		}
	}
	return k, nil
}

// ActiveKeyID is the id new values are sealed with.
func (k *Keyring) ActiveKeyID() string { return k.active }

// Seal encrypts plaintext and returns the stored form and the key id used.
func (k *Keyring) Seal(plaintext string) (sealed, keyID string, err error) {
	aead, ok := k.aeads[k.active]
	if !ok {
		return "", "", fmt.Errorf("active encryption key %q is missing", k.active)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", "", err
	}
	// The key id is authenticated as additional data: a value sealed with one
	// key cannot be relabelled as another.
	out := aead.Seal(nonce, nonce, []byte(plaintext), []byte(k.active))
	return SealedPrefix + ":" + k.active + ":" + base64.RawURLEncoding.EncodeToString(out), k.active, nil
}

// Open decrypts a value produced by Seal.
func (k *Keyring) Open(sealed, keyID string) (string, error) {
	parts := strings.SplitN(sealed, ":", 3)
	if len(parts) != 3 || parts[0] != SealedPrefix {
		return "", fmt.Errorf("value is not sealed")
	}
	if keyID == "" {
		keyID = parts[1]
	}
	if parts[1] != keyID {
		return "", fmt.Errorf("sealed value is labelled %q, expected %q", parts[1], keyID)
	}
	aead, ok := k.aeads[keyID]
	if !ok {
		return "", fmt.Errorf("encryption key %q is not configured", keyID)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", err
	}
	if len(raw) < aead.NonceSize() {
		return "", fmt.Errorf("sealed value is truncated")
	}
	nonce, body := raw[:aead.NonceSize()], raw[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, body, []byte(keyID))
	if err != nil {
		return "", fmt.Errorf("sealed value does not open with key %q", keyID)
	}
	return string(plain), nil
}

// NewToken returns a URL-safe random token of n bytes of entropy.
func NewToken(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// NewHex returns n bytes of entropy as lowercase hex.
func NewHex(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// HashToken is the one-way form stored for bearer tokens: the panel keeps the
// hash, the user keeps the token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// KeyID is the id a protocol engine counts a credential under. olcrtc exposes
// per-key traffic as hex(sha256(key))[:16], so the panel maps usage the same way.
func KeyID(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])[:16]
}

// Equal compares two secrets without leaking their length through timing.
func Equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Signer produces and verifies short opaque values: the OAuth state, the CSRF
// token. It is a keyed hash, so a value cannot be forged without the key.
type Signer struct{ key []byte }

// NewSigner derives a signer from the panel secret.
func NewSigner(secret string) *Signer {
	sum := sha256.Sum256([]byte("vpn-signer:" + secret))
	return &Signer{key: sum[:]}
}

// Sign returns payload and its signature, joined by a dot.
func (s *Signer) Sign(payload string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Verify checks the signature and returns the payload.
func (s *Signer) Verify(signed string) (string, error) {
	payload, sig, ok := strings.Cut(signed, ".")
	if !ok {
		return "", fmt.Errorf("value is not signed")
	}
	raw, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return "", fmt.Errorf("signature is not base64: %w", err)
	}
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(payload))
	if subtle.ConstantTimeCompare(raw, mac.Sum(nil)) != 1 {
		return "", fmt.Errorf("signature does not match")
	}
	return payload, nil
}
