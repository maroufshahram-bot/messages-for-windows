package main

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

var gsmAlphabet = []rune("@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà")
var gsmExtended = map[byte]rune{10: '\f', 20: '^', 40: '{', 41: '}', 47: '\\', 60: '[', 61: '~', 62: ']', 64: '|', 101: '€'}

func decodeUSSDPayload(dcs byte, payload []byte) (string, error) {
	if len(payload) == 0 {
		return "", nil
	}
	switch {
	case dcs == 0x11:
		// The CBS language indication occupies the first two octets.
		if len(payload) < 2 {
			return "", fmt.Errorf("incomplete USSD language header")
		}
		return decodeUSSDUnicode(payload[2:])
	case dcs&0xc0 == 0x40:
		if dcs&0x20 != 0 {
			return "", fmt.Errorf("compressed USSD payload")
		}
		switch (dcs >> 2) & 3 {
		case 0:
			return decodeUSSDGSM(payload), nil
		case 1:
			return decodeUSSD8Bit(payload)
		case 2:
			return decodeUSSDUnicode(payload)
		}
	case dcs <= 0x0f || dcs == 0x10 || dcs>>4 == 2 || dcs>>4 == 3:
		decoded := decodeUSSDGSM(payload)
		if dcs == 0x10 {
			runes := []rune(decoded)
			if len(runes) < 3 {
				return "", fmt.Errorf("incomplete USSD language header")
			}
			decoded = strings.TrimSpace(string(runes[3:]))
		}
		return decoded, nil
	case dcs&0xf0 == 0xf0:
		if dcs&4 != 0 {
			return decodeUSSD8Bit(payload)
		}
		return decodeUSSDGSM(payload), nil
	}
	return "", fmt.Errorf("unsupported USSD encoding 0x%02X", dcs)
}

func decodeUSSDGSM(payload []byte) string {
	var text []rune
	escaped := false
	for i := 0; i < len(payload)*8/7; i++ {
		bit := i * 7
		index, shift := bit/8, uint(bit%8)
		ch := payload[index] >> shift
		if shift > 1 && index+1 < len(payload) {
			ch |= payload[index+1] << (8 - shift)
		}
		ch &= 127
		switch {
		case escaped:
			r, ok := gsmExtended[ch]
			if !ok {
				r = '�'
			}
			text = append(text, r)
			escaped = false
		case ch == 27:
			escaped = true
		default:
			text = append(text, gsmAlphabet[ch])
		}
	}
	// The standard uses a CR pad when seven spare bits remain.
	return strings.TrimSpace(string(text))
}
func decodeUSSDUnicode(payload []byte) (string, error) {
	if len(payload)%2 != 0 {
		return "", fmt.Errorf("odd-length Unicode USSD message")
	}
	var order binary.ByteOrder = binary.BigEndian
	if len(payload) >= 2 && payload[0] == 0xff && payload[1] == 0xfe {
		order = binary.LittleEndian
	}
	units := make([]uint16, len(payload)/2)
	for i := range units {
		units[i] = order.Uint16(payload[i*2:])
	}
	return strings.Trim(strings.TrimSpace(string(utf16.Decode(units))), "\ufeff\x00"), nil
}
func decodeUSSD8Bit(payload []byte) (string, error) {
	if !utf8.Valid(payload) {
		return "", fmt.Errorf("USSD returned non-text 8-bit data")
	}
	text := strings.TrimSpace(string(payload))
	for _, r := range text {
		if unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r' {
			return "", fmt.Errorf("USSD returned non-text 8-bit data")
		}
	}
	return text, nil
}
