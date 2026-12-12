package main

import (
	"encoding/binary"
	"reflect"
	"testing"
	"unicode/utf16"
)

func TestReadWindowsContact(t *testing.T) {
	const document = `<?xml version="1.0" encoding="UTF-16"?>
<c:contact xmlns:c="http://schemas.microsoft.com/Contact">
 <c:NameCollection><c:Name><c:GivenName>مریم</c:GivenName><c:FamilyName>رضایی</c:FamilyName></c:Name></c:NameCollection>
 <c:PhoneNumberCollection>
  <c:PhoneNumber><c:Number>+۹۸ (۹۱۲) ۳۴۵-۶۷۸۹</c:Number></c:PhoneNumber>
  <c:PhoneNumber><c:Number>09123456789</c:Number></c:PhoneNumber>
  <c:PhoneNumber><c:Number>021.1234.5678</c:Number></c:PhoneNumber>
  <c:PhoneNumber><c:Number>unlisted</c:Number></c:PhoneNumber>
 </c:PhoneNumberCollection>
</c:contact>`
	for _, caseData := range []struct {
		name  string
		bom   []byte
		order binary.ByteOrder
	}{
		{"little endian", []byte{0xff, 0xfe}, binary.LittleEndian},
		{"big endian", []byte{0xfe, 0xff}, binary.BigEndian},
	} {
		t.Run(caseData.name, func(t *testing.T) {
			data := append([]byte(nil), caseData.bom...)
			for _, unit := range utf16.Encode([]rune(document)) {
				var encoded [2]byte
				caseData.order.PutUint16(encoded[:], unit)
				data = append(data, encoded[:]...)
			}
			want := []contactRecipient{{"مریم رضایی", "+989123456789"}, {"مریم رضایی", "02112345678"}}
			if got := readContact(data, "fallback"); !reflect.DeepEqual(got, want) {
				t.Fatalf("readContact = %#v; want %#v", got, want)
			}
		})
	}
}

func TestReadWindowsContactFallbackAndInvalidData(t *testing.T) {
	const valid = `<contact><PhoneNumberCollection><PhoneNumber><Number>555-0101</Number></PhoneNumber></PhoneNumberCollection></contact>`
	if got := readContact([]byte(valid), "Test person"); len(got) != 1 || got[0] != (contactRecipient{"Test person", "5550101"}) {
		t.Fatalf("unexpected fallback result: %#v", got)
	}
	for _, document := range []string{"<contact>", "<unrelated/>"} {
		if got := readContact([]byte(document), "Fallback"); len(got) != 0 {
			t.Fatalf("unexpected contacts for invalid file: %#v", got)
		}
	}
}
