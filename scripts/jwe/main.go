// Command jwe prints a compact A256GCMKW/A256GCM JWE for test.sh.
//
// Usage: go run ./scripts/jwe <kid> <key-hex> <payload-json>
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

func gcmSeal(key, nonce, plaintext, aad []byte) (ciphertext, tag []byte) {
	block, err := aes.NewCipher(key)
	check(err)
	gcm, err := cipher.NewGCM(block)
	check(err)
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	return sealed[:len(sealed)-gcm.Overhead()], sealed[len(sealed)-gcm.Overhead():]
}

func random(n int) []byte {
	b := make([]byte, n)
	_, err := rand.Read(b)
	check(err)
	return b
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "jwe:", err)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: jwe <kid> <key-hex> <payload-json>")
		os.Exit(2)
	}
	kek, err := hex.DecodeString(os.Args[2])
	check(err)
	b64 := base64.RawURLEncoding.EncodeToString

	// wrap a random content key with the key from approov-config.json
	cek, wrapIV := random(32), random(12)
	encryptedKey, wrapTag := gcmSeal(kek, wrapIV, cek, nil)

	header, err := json.Marshal(map[string]string{
		"alg": "A256GCMKW", "enc": "A256GCM", "kid": os.Args[1],
		"iv": b64(wrapIV), "tag": b64(wrapTag),
	})
	check(err)
	protected := b64(header)

	iv := random(12)
	ciphertext, tag := gcmSeal(cek, iv, []byte(os.Args[3]), []byte(protected))
	fmt.Printf("%s.%s.%s.%s.%s", protected, b64(encryptedKey), b64(iv), b64(ciphertext), b64(tag))
}
