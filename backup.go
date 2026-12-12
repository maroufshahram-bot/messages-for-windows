package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

const backupMagic = "IGW1"

func encryptedBackup(data []byte, password string) ([]byte, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	a, err := backupCipher(password, salt)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	rand.Read(nonce)
	output := append(append([]byte(backupMagic), salt...), nonce...)
	return a.Seal(output, nonce, data, []byte(backupMagic)), nil
}
func decryptedBackup(data []byte, password string) ([]byte, error) {
	if len(data) < 48 || string(data[:4]) != backupMagic {
		return nil, errors.New("not an InboxGuard Windows backup")
	}
	a, err := backupCipher(password, data[4:20])
	if err != nil {
		return nil, err
	}
	offset := 20 + a.NonceSize()
	plain, err := a.Open(nil, data[20:offset], data[offset:], []byte(backupMagic))
	if err != nil {
		return nil, errors.New("incorrect password or damaged backup")
	}
	return plain, nil
}
func backupCipher(password string, salt []byte) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, password, salt, 350000, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
