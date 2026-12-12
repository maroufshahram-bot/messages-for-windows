package main

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"io"
	"strings"
	"unicode/utf16"
)

type contactRecipient struct {
	Name   string
	Number string
}

type windowsContactFile struct {
	XMLName xml.Name
	Names   []struct {
		Display string `xml:"FormattedName"`
		Given   string `xml:"GivenName"`
		Middle  string `xml:"MiddleName"`
		Family  string `xml:"FamilyName"`
	} `xml:"NameCollection>Name"`
	Numbers []string `xml:"PhoneNumberCollection>PhoneNumber>Number"`
}

func readContact(data []byte, fallback string) []contactRecipient {
	little := bytes.HasPrefix(data, []byte{0xff, 0xfe})
	big := bytes.HasPrefix(data, []byte{0xfe, 0xff})
	if little || big {
		var order binary.ByteOrder = binary.BigEndian
		if little {
			order = binary.LittleEndian
		}
		raw := make([]uint16, (len(data)-2)/2)
		for i := range raw {
			raw[i] = order.Uint16(data[2+i*2:])
		}
		data = []byte(string(utf16.Decode(raw)))
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	d := xml.NewDecoder(bytes.NewReader(data))
	if little || big {
		d.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }
	}
	var record windowsContactFile
	if err := d.Decode(&record); err != nil || !strings.EqualFold(record.XMLName.Local, "contact") {
		return nil
	}
	name := strings.TrimSpace(fallback)
	for _, entry := range record.Names {
		candidate := strings.TrimSpace(entry.Display)
		if candidate == "" {
			candidate = strings.Join(strings.Fields(entry.Given+" "+entry.Middle+" "+entry.Family), " ")
		}
		if candidate != "" {
			name = candidate
			break
		}
	}
	var result []contactRecipient
	seen := map[string]bool{}
	for _, raw := range record.Numbers {
		number := strings.NewReplacer(" ", "", "-", "", "(", "", ")", "", ".", "").Replace(normalize(raw))
		key := peerKey(number)
		if numberRx.MatchString(number) && !seen[key] {
			result = append(result, contactRecipient{Name: name, Number: number})
			seen[key] = true
		}
	}
	return result
}
