package harbor
import (
 "crypto/md5"
 "crypto/sha1"
 "crypto/sha256"
 "crypto/hmac"
 "crypto/rsa"
 "crypto/rand"
 "crypto/ecdh"
 "crypto/aes"
 "crypto/cipher"
 "crypto/tls"
)
func relay(data, key []byte) {
 a := md5.Sum(data); b := sha1.Sum(data)
 tag := hmac.New(sha256.New, key)
 signing, _ := rsa.GenerateKey(rand.Reader, 2048)
 peer, _ := ecdh.X25519().GenerateKey(rand.Reader)
 block, _ := aes.NewCipher(make([]byte,32))
 gcm, _ := cipher.NewGCM(block)
 transport := &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
 _, _, _, _, _, _ = a,b,tag,signing,peer,gcm
 _ = transport
}
