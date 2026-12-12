package main

import (
	"bytes"
	"testing"
)

func TestClassifyPersian(t *testing.T) {
	db := defaults()
	cases := []struct{ peer, body, want string }{
		{"bank", "واریز به حساب، مانده حساب ۲۰۰۰۰", "bank"},
		{"bank", "رمز پویا ۱۲۲۲", "service"},
		{"09000000000", "ابلاغیه جدید، روی لینک کلیک کنید https://post.ir.example.com/x", "spam"},
		{"1234", "حراج ویژه، همین حالا خرید کنید", "promo"},
	}
	for _, c := range cases {
		class, _ := classify(db, c.peer, c.body)
		if class != c.want {
			t.Errorf("%q => %s, want %s", c.body, class, c.want)
		}
	}
	db.Threads["bank"] = Thread{Trust: "blocked"}
	if class, _ := classify(db, "bank", "سلام"); class != "spam" {
		t.Fatal("blocked sender did not enter Spam")
	}
}
func TestIranNumbersAndLearnedPatterns(t *testing.T) {
	for _, n := range []string{"۰۹۱۲۳۴۵۶۷۸۹", "+989123456789", "00989123456789"} {
		if peerKey(n) != "09123456789" {
			t.Fatal(n)
		}
	}
	db := defaults()
	db.Learned[digest("یک پیام تکراری با شماره ۱۲۳۴۵۶ ذخیره شده است")] = true
	if class, _ := classify(db, "321", "یک پیام تکراری با شماره 654321 ذخیره شده است"); class != "spam" {
		t.Fatal(class)
	}
}
func TestEncryptedBackup(t *testing.T) {
	raw := []byte(`{"body":"سلام"}`)
	encrypted, err := encryptedBackup(raw, "testing password")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted, raw) {
		t.Fatal("plaintext in ciphertext")
	}
	plain, err := decryptedBackup(encrypted, "testing password")
	if err != nil || !bytes.Equal(plain, raw) {
		t.Fatal(err)
	}
	if _, err = decryptedBackup(encrypted, "incorrect password"); err == nil {
		t.Fatal("wrong password accepted")
	}
	encrypted[len(encrypted)-1] ^= 1
	if _, err = decryptedBackup(encrypted, "testing password"); err == nil {
		t.Fatal("corrupted backup accepted")
	}
}
