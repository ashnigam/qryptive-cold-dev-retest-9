package main

import (
	"crypto/sha1"
	"crypto/sha256"
	"golang.org/x/crypto/bcrypt"
)

func digest(b []byte) [32]byte { return sha256.Sum256(b) }

func legacyPartnerSum(b []byte) [20]byte { return sha1.Sum(b) }

func hashPassword(p string) ([]byte, error) { return bcrypt.GenerateFromPassword([]byte(p), 12) }
