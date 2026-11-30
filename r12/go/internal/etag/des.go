package etag

import "crypto/des"

func Triple(key []byte) { des.NewTripleDESCipher(key) }
