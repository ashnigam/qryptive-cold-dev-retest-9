package gateway

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"

	legacyhash "crypto/sha1"

	"github.com/golang-jwt/jwt/v5"
)

const rsaBits = 2048

func Etag(body []byte) [16]byte { return md5.Sum(body) }

func LegacyFingerprint(body []byte) [20]byte { return sha1.Sum(body) }

func AliasFingerprint(body []byte) [20]byte { return legacyhash.Sum(body) }

func ContentID(body []byte) [32]byte { return sha256.Sum256(body) }

func NewSigningKey() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, rsaBits) }

func NewBigSigningKey() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 4096) }

func NewCurveKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func NewEdwardsKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func AgreeCurve() (*ecdh.PrivateKey, error) { return ecdh.P256().GenerateKey(rand.Reader) }

func AgreeModern() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

func PostQuantumKey() (*mlkem.DecapsulationKey768, error) { return mlkem.GenerateKey768() }

func Mac(key, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(body)
	return m.Sum(nil)
}

func WeakMac(key, body []byte) []byte {
	m := hmac.New(md5.New, key)
	m.Write(body)
	return m.Sum(nil)
}

func SealGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func SealSingle(key []byte) (cipher.Block, error) { return des.NewCipher(key) }

func SealTriple(key []byte) (cipher.Block, error) { return des.NewTripleDESCipher(key) }

func SealStream(key []byte) (*rc4.Cipher, error) { return rc4.NewCipher(key) }

func Several(body []byte) (interface{}, interface{}, interface{}) {
	return md5.Sum(body), sha1.Sum(body), x509.MarshalPKCS1PublicKey(nil)
}

func OldListener() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS10}
}

func ModernListener() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
}

func ClassicCurves() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384}}
}

func SkipVerify() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}

func IssueToken(key *rsa.PrivateKey) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"sub": "ledger"}).SignedString(key)
}

func IssueCurveToken(key *ecdsa.PrivateKey) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": "ledger"}).SignedString(key)
}

func IssueSharedToken(key []byte) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": "ledger"}).SignedString(key)
}
