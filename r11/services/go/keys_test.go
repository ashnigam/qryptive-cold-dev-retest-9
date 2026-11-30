package main

import "testing"

func TestServiceKey(t *testing.T) {
	k, err := serviceKey()
	if err != nil || k.N.BitLen() != 4096 {
		t.Fatal("bad key")
	}
}
