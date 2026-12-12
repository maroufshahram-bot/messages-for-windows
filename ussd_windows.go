package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"
	"unsafe"
)

var (
	accountStatics     = guid{0xaa7f4d24, 0xafc1, 0x4fc8, [8]byte{0xae, 0x9a, 0xa9, 0x17, 0x53, 0x10, 0xfa, 0xad}}
	ussdSessionStatics = guid{0x2f9acf82, 0x1001, 0x4d5d, [8]byte{0xbf, 0x81, 0x2a, 0xba, 0x1b, 0x4b, 0xe4, 0xa8}}
	ussdMessageFactory = guid{0x2f9acf82, 0x1003, 0x4d5d, [8]byte{0xbf, 0x81, 0x2a, 0xba, 0x1b, 0x4b, 0xe4, 0xa8}}
	ussdCode           = regexp.MustCompile(`^[*#][0-9*#]{1,61}#$`)
	ussdAnswer         = regexp.MustCompile(`^[0-9]{1,12}$`)
)

func networkFactory(class string, id *guid) (*object, error) {
	name, err := hstring("Windows.Networking.NetworkOperators." + class)
	if err != nil {
		return nil, err
	}
	defer freeString(name)
	var factory *object
	hr, _, _ := winrt.NewProc("RoGetActivationFactory").Call(name, uintptr(unsafe.Pointer(id)), uintptr(unsafe.Pointer(&factory)))
	return factory, check("Open "+class, hr)
}
func openUSSD() (*object, error) {
	accounts, err := networkFactory("MobileBroadbandAccount", &accountStatics)
	if err != nil {
		return nil, err
	}
	defer accounts.release()
	var ids *object
	if err = check("List mobile broadband accounts", accounts.call(6, uintptr(unsafe.Pointer(&ids)))); err != nil {
		return nil, err
	}
	defer ids.release()
	var count uint32
	if err = check("Count mobile broadband accounts", ids.call(7, uintptr(unsafe.Pointer(&count)))); err != nil {
		return nil, err
	}
	if count != 1 {
		return nil, fmt.Errorf("USSD preview requires one eligible mobile broadband account; Windows found %d", count)
	}
	var id uintptr
	if err = check("Find the mobile broadband account", ids.call(6, 0, uintptr(unsafe.Pointer(&id)))); err != nil {
		return nil, err
	}
	defer freeString(id)
	factory, err := networkFactory("UssdSession", &ussdSessionStatics)
	if err != nil {
		return nil, err
	}
	defer factory.release()
	var session *object
	err = check("Open USSD session", factory.call(6, id, uintptr(unsafe.Pointer(&session))))
	return session, err
}
func closeUSSD(session *object) {
	if session != nil {
		session.call(7)
		session.release()
	}
}
func runUSSD(current **object, value string) (string, error) {
	value = strings.ReplaceAll(normalize(value), " ", "")
	if (*current == nil && !ussdCode.MatchString(value)) || (*current != nil && !ussdAnswer.MatchString(value)) {
		return "", fmt.Errorf("Enter a USSD code ending in # or a numeric menu reply")
	}
	if *current == nil {
		session, err := openUSSD()
		if err != nil {
			return "", err
		}
		*current = session
	}
	keep := false
	defer func() {
		if !keep {
			closeUSSD(*current)
			*current = nil
		}
	}()
	factory, err := networkFactory("UssdMessage", &ussdMessageFactory)
	if err != nil {
		return "", err
	}
	defer factory.release()
	input, err := hstring(value)
	if err != nil {
		return "", err
	}
	defer freeString(input)
	var message, operation, reply, response *object
	if err = check("Create USSD request", factory.call(6, input, uintptr(unsafe.Pointer(&message)))); err != nil {
		return "", err
	}
	defer message.release()
	if err = check("Submit USSD request", (*current).call(6, uintptr(unsafe.Pointer(message)), uintptr(unsafe.Pointer(&operation)))); err != nil {
		return "", err
	}
	defer operation.release()
	if err = waitOperation(operation, 30*time.Second, &reply); err != nil {
		return "", err
	}
	defer reply.release()
	var code uint32
	if err = check("Read USSD result code", reply.call(6, uintptr(unsafe.Pointer(&code)))); err != nil {
		return "", err
	}
	keep = code == 1
	var payloadNote string
	if err = check("Read USSD response", reply.call(7, uintptr(unsafe.Pointer(&response)))); err == nil && response != nil {
		defer response.release()
		var text string
		text, payloadNote = ussdResponseText(response)
		if text != "" {
			return text, nil
		}
	} else if err != nil {
		payloadNote = err.Error()
	} else {
		payloadNote = "Windows returned no response object."
	}
	if keep {
		return "The network is waiting for a selection, but the menu text is unavailable. You can close the session.\n" + payloadNote, nil
	}

	if code == 0 {
		return "USSD completed without readable text.\n" + payloadNote, nil
	}
	reasons := map[uint32]string{2: "Session terminated.", 3: "Another app is using USSD.", 4: "The modem or network does not support this request.", 5: "Network timed out."}
	if text := reasons[code]; text != "" {
		return text, nil
	}
	return "", fmt.Errorf("USSD result %d", code)
}

func ussdResponseText(response *object) (string, string) {
	var dcs byte
	dcsErr := check("Read USSD encoding", response.call(6, uintptr(unsafe.Pointer(&dcs))))
	text, textErr := readString(response, 10)
	if (dcsErr != nil || dcs <= 0x0f) && textErr == nil && strings.TrimSpace(text) != "" {
		return text, ""
	}
	var size uint32
	var data *byte
	err := check("Read raw USSD payload", response.call(8, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&data))))
	if data != nil {
		defer winrt.NewProc("CoTaskMemFree").Call(uintptr(unsafe.Pointer(data)))
	}
	if err != nil {
		return "", err.Error()
	}
	if size == 0 || data == nil {
		if textErr == nil && strings.TrimSpace(text) != "" {
			return text, ""
		}
		return "", "Windows returned an empty payload (0 bytes)."
	}
	if size > 65536 {
		return "", fmt.Sprintf("Unexpected USSD payload size (%d bytes).", size)
	}
	if dcsErr != nil {
		return "", fmt.Sprintf("%s (%d bytes).", dcsErr, size)
	}
	decoded, err := decodeUSSDPayload(dcs, unsafe.Slice(data, size))
	if err == nil && strings.TrimSpace(decoded) != "" {
		return decoded, ""
	}
	note := fmt.Sprintf("Payload: %d bytes; encoding: 0x%02X.", size, dcs)
	if err != nil {
		note += " " + err.Error()
	}
	return "", note
}
