package main

import (
	"crypto/rsa"
	"crypto/rand"
	"fmt"
)

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	fmt.Println(k.N.BitLen(), k2.N.BitLen())
}
