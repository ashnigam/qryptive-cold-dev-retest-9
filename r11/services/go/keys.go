package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func devKey() (*rsa.PrivateKey, error) {
	// throwaway key for local tests
	return rsa.GenerateKey(rand.Reader, 1024)
}

func serviceKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 4096)
}

func keyOfSize(bits int) (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, bits)
}

func partnerKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}
