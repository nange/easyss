package crypto

import (
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

const (
	saltSize            = 16
	keySize             = 32
	masterKDFIterations = 100_000

	masterKDFInfo    = "easyss-v3-master"
	bootstrapKDFInfo = "easyss-v3-bootstrap"
	sessionKDFInfo   = "easyss-v3-session"
	probeKDFInfo     = "easyss-v3-probe"
)

// ErrPasswordEmpty 表示配置里没有可用的 master password。调用方（例如
// 托盘的中文错误提示）可以用 errors.Is 识别它，而不必匹配错误文本。
var ErrPasswordEmpty = errors.New("crypto: password is empty")

func DeriveMasterKey(password string) ([]byte, error) {
	if password == "" {
		return nil, ErrPasswordEmpty
	}
	key, err := pbkdf2.Key(sha256.New, password, []byte(masterKDFInfo), masterKDFIterations, keySize)
	if err != nil {
		return nil, fmt.Errorf("crypto: failed to derive master key: %w", err)
	}
	return key, nil
}

type BootstrapKeys struct {
	Key         [32]byte
	NoncePrefix [4]byte
}

func DeriveBootstrapKeys(masterKey, salt []byte) (BootstrapKeys, error) {
	var bk BootstrapKeys
	keyLen := len(bk.Key) + len(bk.NoncePrefix)
	key, err := hkdf.Key(sha256.New, masterKey, salt, bootstrapKDFInfo, keyLen)
	if err != nil {
		return bk, err
	}
	offset := 0
	for _, dst := range [][]byte{bk.Key[:], bk.NoncePrefix[:]} {
		offset += copy(dst, key[offset:])
	}
	return bk, nil
}

type SessionKeys struct {
	C2SKey         [32]byte
	S2CKey         [32]byte
	C2SNoncePrefix [4]byte
	S2CNoncePrefix [4]byte
}

func DeriveSessionKeys(masterKey, salt []byte) (SessionKeys, error) {
	var sk SessionKeys
	keyLen := len(sk.C2SKey) + len(sk.S2CKey) + len(sk.C2SNoncePrefix) + len(sk.S2CNoncePrefix)
	key, err := hkdf.Key(sha256.New, masterKey, salt, sessionKDFInfo, keyLen)
	if err != nil {
		return sk, err
	}
	offset := 0
	for _, dst := range [][]byte{sk.C2SKey[:], sk.S2CKey[:], sk.C2SNoncePrefix[:], sk.S2CNoncePrefix[:]} {
		offset += copy(dst, key[offset:])
	}
	return sk, nil
}

func GenerateSalt() ([]byte, error) {
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	return salt, nil
}

// ProbeToken 为 /v3/probe 端点派生能力令牌。
// 客户端和服务端从主密钥派生相同的 16 字节值；
// 经 base64url 编码后，与代理握手所用的 x-es salt 形状在线路上完全一致。
func ProbeToken(masterKey []byte) (string, error) {
	b, err := hkdf.Key(sha256.New, masterKey, nil, probeKDFInfo, saltSize)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
