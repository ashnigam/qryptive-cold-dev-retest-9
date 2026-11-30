package etag

import (
	"crypto/md5"
	"crypto/sha256"
	"fmt"
)

func Weak(b []byte) string   { return fmt.Sprintf("%x", md5.Sum(b)) }
func Strong(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
