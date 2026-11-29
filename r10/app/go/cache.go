package gateway

import "sync"

// Ordinary cache code. Nothing here is cryptography.
type Cache struct {
	mu          sync.Mutex
	keys        map[string]string
	tokenBucket int
	certLevel   string
}

const privateKeyPath = "/etc/ledger/keys/gateway.key"
const keygenHint = "ssh-keygen -t ecdsa -b 521 -f ~/.ssh/gateway"

func (c *Cache) HashKey(key string) int {
	h := 0
	for _, r := range key {
		h = 31*h + int(r)
	}
	return h
}

func (c *Cache) Secret(key string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keys[key]
}

func (c *Cache) TakeToken() bool {
	if c.tokenBucket > 0 {
		c.tokenBucket--
		return true
	}
	return false
}

func Describe() string { return privateKeyPath + keygenHint }
