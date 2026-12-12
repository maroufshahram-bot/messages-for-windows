package main

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func TestUSSDPersianMenu(t *testing.T) {
	const menu = "۱. مانده حساب\n۲. بسته اینترنت"
	var raw []byte
	for _, u := range utf16.Encode([]rune(menu)) {
		raw = binary.BigEndian.AppendUint16(raw, u)
	}
	text, err := decodeUSSDPayload(0x48, raw)
	if text != menu || err != nil {
		t.Fatalf("decoded %q, err=%v", text, err)
	}
}
func TestUSSDDefaultAndUnknownEncoding(t *testing.T) {
	text, err := decodeUSSDPayload(0x0f, []byte{0xe8, 0x32, 0x9b, 0xfd, 0x06})
	if text != "hello" || err != nil {
		t.Fatalf("decoded %q, err=%v", text, err)
	}
	if _, err := decodeUSSDPayload(0x48, []byte{0}); err == nil {
		t.Fatal("truncated Unicode accepted")
	}
	if _, err := decodeUSSDPayload(0x49, []byte{}); err != nil {
		t.Fatal("empty payload should be distinguishable")
	}
	if _, err := decodeUSSDPayload(0x60, []byte{0}); err == nil {
		t.Fatal("compressed payload accepted")
	}
}
