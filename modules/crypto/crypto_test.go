package crypto

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Ключ в том же формате, что и в env: идентификатор и base64-тело.
const (
	testKeyA = "k1:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	testKeyB = "k2:ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA="
)

func newTestKeyring(t *testing.T, pairs ...string) *Keyring {
	t.Helper()
	kr, err := NewKeyring(pairs...)
	require.NoError(t, err)
	require.NotNil(t, kr)
	return kr
}

func TestNewKeyringRejectsBadInput(t *testing.T) {
	cases := map[string][]string{
		"пусто":                {},
		"нет разделителя":      {"justakey"},
		"нет тела":             {"k1"},
		"не base64":            {"k1:%%%not-base64%%%"},
		"короткий ключ":        {"k1:YWJj"},
		"дубль идентификатора": {testKeyA, testKeyA},
	}
	for name, pairs := range cases {
		t.Run(name, func(t *testing.T) {
			kr, err := NewKeyring(pairs...)
			require.Error(t, err)
			assert.Nil(t, kr)
		})
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	kr := newTestKeyring(t, testKeyA)
	plain := "https://centraluniversity.ktalk.ru/tn45vb5adfvc | секрет: 你好"

	sealed, keyID, err := kr.Seal(plain)
	require.NoError(t, err)
	assert.Equal(t, kr.ActiveKeyID(), keyID)
	assert.NotContains(t, sealed, plain)
	assert.True(t, strings.HasPrefix(sealed, SealedPrefix))

	opened, err := kr.Open(sealed, keyID)
	require.NoError(t, err)
	assert.Equal(t, plain, opened)
}

func TestSealIsNonDeterministic(t *testing.T) {
	kr := newTestKeyring(t, testKeyA)

	first, _, err := kr.Seal("one and the same plaintext")
	require.NoError(t, err)
	second, _, err := kr.Seal("one and the same plaintext")
	require.NoError(t, err)

	assert.NotEqual(t, first, second, "nonce обязан рандомизировать шифртекст")
}

func TestOpenRejectsForeignAndTamperedCiphertext(t *testing.T) {
	kr := newTestKeyring(t, testKeyA)
	sealed, keyID, err := kr.Seal("payload")
	require.NoError(t, err)

	t.Run("чужой ключ", func(t *testing.T) {
		other := newTestKeyring(t, testKeyB)
		_, err := other.Open(sealed, keyID)
		require.Error(t, err)
	})

	t.Run("подмена байта", func(t *testing.T) {
		raw := []byte(sealed)
		raw[len(raw)-1] ^= 0xff
		_, err := kr.Open(string(raw), keyID)
		require.Error(t, err)
	})

	t.Run("неизвестный идентификатор", func(t *testing.T) {
		_, err := kr.Open(sealed, "k9")
		require.Error(t, err)
	})
}

func TestRotationOpensOldSecretsAndSealsNew(t *testing.T) {
	old := newTestKeyring(t, testKeyA)
	sealed, keyID, err := old.Seal("issued before rotation")
	require.NoError(t, err)
	require.Equal(t, "k1", keyID)

	// k2 первым в списке — активный: старые секреты ещё читаются, новые пишутся им.
	rotated := newTestKeyring(t, testKeyB, testKeyA)
	assert.Equal(t, "k2", rotated.ActiveKeyID())

	opened, err := rotated.Open(sealed, keyID)
	require.NoError(t, err)
	assert.Equal(t, "issued before rotation", opened)

	resealed, newKeyID, err := rotated.Seal("issued after rotation")
	require.NoError(t, err)
	assert.Equal(t, "k2", newKeyID)

	// После вывода k1 из набора старый секрет больше не читается.
	afterRetire, err := NewKeyring(testKeyB)
	require.NoError(t, err)
	_, err = afterRetire.Open(sealed, keyID)
	require.Error(t, err)

	opened, err = afterRetire.Open(resealed, newKeyID)
	require.NoError(t, err)
	assert.Equal(t, "issued after rotation", opened)
}

func TestHashTokenIsStableAndOpaque(t *testing.T) {
	token, err := NewToken(32)
	require.NoError(t, err)
	// Токен кодируется в base64url без паддинга: 32 байта дают 43 символа.
	assert.Regexp(t, "^[A-Za-z0-9_-]+$", token)
	assert.GreaterOrEqual(t, len(token), 32)

	hash := HashToken(token)
	assert.Equal(t, hash, HashToken(token), "хеш должен быть детерминированным")
	assert.NotContains(t, hash, token)
	assert.NotEqual(t, hash, HashToken(token+"x"))
}

func TestTokensAreUnique(t *testing.T) {
	seen := make(map[string]struct{}, 64)
	for i := 0; i < 64; i++ {
		token, err := NewToken(16)
		require.NoError(t, err)
		_, dup := seen[token]
		require.False(t, dup, "повтор токена означает сломанный генератор")
		seen[token] = struct{}{}
	}
}

func TestKeyIDIsShortHex(t *testing.T) {
	id := KeyID("trusted-secret")
	assert.Len(t, id, 16)
	assert.Regexp(t, "^[0-9a-f]{16}$", id)
	assert.Equal(t, id, KeyID("trusted-secret"))
	assert.NotEqual(t, id, KeyID("trusted-secret "))
}

func TestEqualComparesInConstantTime(t *testing.T) {
	assert.True(t, Equal("token", "token"))
	assert.False(t, Equal("token", "Token"))
	assert.False(t, Equal("token", "toke"))
	assert.True(t, Equal("", ""))
}

func TestSignerRoundTripAndTamperDetection(t *testing.T) {
	signer := NewSigner("signing-secret")

	signed := signer.Sign("state-42")
	assert.Contains(t, signed, ".")
	assert.NotEqual(t, signed, "state-42")

	payload, err := signer.Verify(signed)
	require.NoError(t, err)
	assert.Equal(t, "state-42", payload)

	t.Run("чужая подпись", func(t *testing.T) {
		foreign := NewSigner("another-secret")
		_, err := foreign.Verify(signed)
		require.Error(t, err)
	})

	t.Run("испорченная подпись", func(t *testing.T) {
		broken := strings.TrimSuffix(signed, "."+strings.Split(signed, ".")[1]) + ".deadbeef"
		_, err := signer.Verify(broken)
		require.Error(t, err)
	})

	t.Run("нет подписи", func(t *testing.T) {
		_, err := signer.Verify("state-42")
		require.Error(t, err)
	})
}
