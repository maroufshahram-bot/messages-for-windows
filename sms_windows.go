package main

import (
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

type guid struct {
	a    uint32
	b, c uint16
	d    [8]byte
}

var (
	winrt               = syscall.NewLazyDLL("combase.dll")
	deviceStatics       = guid{0x65c78325, 0x1031, 0x491e, [8]byte{0x8f, 0xb6, 0xef, 0x99, 0x91, 0xaf, 0xe3, 0x63}}
	textMessage         = guid{0x22a0d893, 0x4555, 0x4755, [8]byte{0xb5, 0xa1, 0xe7, 0xfd, 0x84, 0x95, 0x5f, 0x8d}}
	messageBase         = guid{0x2cf0fe30, 0xfe50, 0x4fc6, [8]byte{0xaa, 0x88, 0x4c, 0xcf, 0xe2, 0x7a, 0x29, 0xea}}
	asyncInfo           = guid{0x00000036, 0, 0, [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	ruleFactory         = guid{0x00c36508, 0x6296, 0x4f29, [8]byte{0x9a, 0xad, 0x89, 0x20, 0xce, 0xba, 0x3c, 0xe8}}
	rulesFactory        = guid{0xa09924ed, 0x6e2e, 0x4530, [8]byte{0x9f, 0xde, 0x46, 0x5d, 0x02, 0xee, 0xd0, 0x0e}}
	registrationStatics = guid{0x63a05464, 0x2898, 0x4778, [8]byte{0xa0, 0x3c, 0x6f, 0x99, 0x49, 0x07, 0xd6, 0x3a}}
	unknown             = guid{d: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	agile               = guid{0x94ea2b94, 0xe9cc, 0x49e0, [8]byte{0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90}}
)

type object struct{ methods *[24]uintptr }

//go:uintptrescapes
func (o *object) call(slot int, args ...uintptr) uintptr {
	result, _, _ := syscall.SyscallN(o.methods[slot], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	runtime.KeepAlive(o)
	return result
}
func (o *object) release() {
	if o != nil {
		o.call(2)
	}
}
func (o *object) query(id *guid, out **object) error {
	return check("QueryInterface", o.call(0, uintptr(unsafe.Pointer(id)), uintptr(unsafe.Pointer(out))))
}
func check(stage string, result uintptr) error {
	if int32(result) < 0 {
		return fmt.Errorf("%s: 0x%08X", stage, uint32(result))
	}
	return nil
}
func hstring(value string) (uintptr, error) {
	units := append(utf16.Encode([]rune(value)), 0)
	var out uintptr
	result, _, _ := winrt.NewProc("WindowsCreateString").Call(uintptr(unsafe.Pointer(&units[0])), uintptr(len(units)-1), uintptr(unsafe.Pointer(&out)))
	return out, check("Create WinRT string", result)
}
func freeString(value uintptr) { winrt.NewProc("WindowsDeleteString").Call(value) }
func readString(o *object, slot int) (string, error) {
	var value uintptr
	if err := check("Read SMS field", o.call(slot, uintptr(unsafe.Pointer(&value)))); err != nil {
		return "", err
	}
	if value == 0 {
		return "", nil
	}
	defer freeString(value)
	var length uint32
	ptr, _, _ := winrt.NewProc("WindowsGetStringRawBuffer").Call(value, uintptr(unsafe.Pointer(&length)))
	if ptr == 0 {
		return "", nil
	}
	return string(utf16.Decode(unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), length))), nil
}

func getFactory(class string, id *guid) (*object, error) {
	name, err := hstring("Windows.Devices.Sms." + class)
	if err != nil {
		return nil, err
	}
	defer freeString(name)
	var factory *object
	result, _, _ := winrt.NewProc("RoGetActivationFactory").Call(name, uintptr(unsafe.Pointer(id)), uintptr(unsafe.Pointer(&factory)))
	return factory, check("Open "+class, result)
}

func defaultModem() (*object, error) {
	factory, err := getFactory("SmsDevice2", &deviceStatics)
	if err != nil {
		return nil, err
	}
	defer factory.release()
	var modem *object
	if err := check("Get default SMS modem", factory.call(8, uintptr(unsafe.Pointer(&modem)))); err != nil {
		return nil, err
	}
	if modem == nil {
		return nil, fmt.Errorf("Windows returned no SMS modem")
	}
	return modem, nil
}
func probe() (string, error) {
	modem, err := defaultModem()
	if err != nil {
		return "", err
	}
	defer modem.release()
	var state uint32
	if err := check("Get SMS modem status", modem.call(12, uintptr(unsafe.Pointer(&state)))); err != nil {
		return "", err
	}
	names := [...]string{"Off", "Ready", "SIM not inserted", "Bad SIM", "Device failure", "Subscription not activated", "Device locked", "Device blocked"}
	if state >= uint32(len(names)) {
		return fmt.Sprintf("SMS modem status: %d", state), nil
	}
	return "SMS modem: " + names[state], nil
}
func sendSMS(number, body string) error {
	modem, err := defaultModem()
	if err != nil {
		return err
	}
	defer modem.release()
	class, err := hstring("Windows.Devices.Sms.SmsTextMessage2")
	if err != nil {
		return err
	}
	defer freeString(class)
	var instance, msg, messageInterface, operation, reply *object
	hr, _, _ := winrt.NewProc("RoActivateInstance").Call(class, uintptr(unsafe.Pointer(&instance)))
	if err := check("Create text message", hr); err != nil {
		return err
	}
	defer instance.release()
	if err := instance.query(&textMessage, &msg); err != nil {
		return err
	}
	defer msg.release()
	for _, field := range []struct {
		slot  int
		value string
	}{{8, number}, {11, body}} {
		value, err := hstring(field.value)
		if err != nil {
			return err
		}
		err = check("Set SMS field", msg.call(field.slot, value))
		freeString(value)
		if err != nil {
			return err
		}
	}
	if err := msg.query(&messageBase, &messageInterface); err != nil {
		return err
	}
	defer messageInterface.release()
	if err := check("Submit SMS", modem.call(14, uintptr(unsafe.Pointer(messageInterface)), uintptr(unsafe.Pointer(&operation)))); err != nil {
		return err
	}
	defer operation.release()
	if err := waitOperation(operation, 45*time.Second, &reply); err != nil {
		return err
	}
	defer reply.release()
	var success byte
	if err := check("Read send status", reply.call(6, uintptr(unsafe.Pointer(&success)))); err != nil {
		return err
	}
	if success != 0 {
		return nil
	}
	var code uint32
	if err := check("Read modem error", reply.call(9, uintptr(unsafe.Pointer(&code)))); err != nil {
		return err
	}
	return fmt.Errorf("modem rejected the message (SMS modem error %d)", code)
}

type receivedSMS struct{ sender, body, problem string }

var incoming = make(chan receivedSMS, 64)

type eventHandler struct{ methods *[4]uintptr }

var receiverMethods = [4]uintptr{
	syscall.NewCallback(func(self *eventHandler, id *guid, out **eventHandler) uintptr {
		*out = nil
		if *id != unknown && *id != agile && *id != receiverIID {
			return 0x80004002
		}
		*out = self
		return 0
	}),
	syscall.NewCallback(func(_ uintptr) uintptr { return 2 }),
	syscall.NewCallback(func(_ uintptr) uintptr { return 1 }),
	syscall.NewCallback(func(_, _ uintptr, details *object) uintptr {
		if details == nil {
			return 0
		}
		var item receivedSMS
		var text *object
		err := check("Open incoming text SMS", details.call(7, uintptr(unsafe.Pointer(&text))))
		if err == nil && text != nil {
			item.sender, err = readString(text, 9)
			if err == nil {
				item.body, err = readString(text, 10)
			}
			text.release()
		} else if err == nil {
			err = fmt.Errorf("Windows provided no SMS body")
		}
		ack := check("Acknowledge incoming SMS", details.call(14))
		if err == nil {
			err = ack
		}
		if err != nil {
			item.problem = err.Error()
		}
		select {
		case incoming <- item:
		default:
		}
		return 0
	}),
}
var receiver = eventHandler{methods: &receiverMethods}

type listener struct {
	registration *object
	token        int64
}

func registerListener() (*listener, error) {
	factory, err := getFactory("SmsFilterRule", &ruleFactory)
	if err != nil {
		return nil, err
	}
	defer factory.release()
	var rule, rules, vector, registration *object
	if err := check("Create text SMS filter", factory.call(6, 1, uintptr(unsafe.Pointer(&rule)))); err != nil {
		return nil, err
	}
	defer rule.release()
	setFactory, err := getFactory("SmsFilterRules", &rulesFactory)
	if err != nil {
		return nil, err
	}
	defer setFactory.release()
	if err := check("Create SMS filter set", setFactory.call(6, 3, uintptr(unsafe.Pointer(&rules)))); err != nil {
		return nil, err
	}
	defer rules.release()
	if err := check("Open SMS filter list", rules.call(7, uintptr(unsafe.Pointer(&vector)))); err != nil {
		return nil, err
	}
	defer vector.release()
	if err := check("Add SMS filter", vector.call(13, uintptr(unsafe.Pointer(rule)))); err != nil {
		return nil, err
	}
	manager, err := getFactory("SmsMessageRegistration", &registrationStatics)
	if err != nil {
		return nil, err
	}
	defer manager.release()
	id, err := hstring(fmt.Sprintf("InboxGuard.SurfacePreview.%d", syscall.Getpid()))
	if err != nil {
		return nil, err
	}
	defer freeString(id)
	if err := check("Register SMS listener", manager.call(7, id, uintptr(unsafe.Pointer(rules)), uintptr(unsafe.Pointer(&registration)))); err != nil {
		return nil, err
	}
	var token int64
	if err := check("Subscribe to received SMS", registration.call(8, uintptr(unsafe.Pointer(&receiver)), uintptr(unsafe.Pointer(&token)))); err != nil {
		registration.call(7)
		registration.release()
		return nil, err
	}
	return &listener{registration, token}, nil
}

func (l *listener) close() error {
	defer l.registration.release()
	l.registration.call(9, uintptr(l.token))
	return check("Unregister SMS listener", l.registration.call(7))
}

var receiverIID = guid{0x33f985c7, 0xdcfa, 0x531f, [8]byte{0x9c, 0xce, 0xee, 0x5e, 0x6c, 0x26, 0xb1, 0xe6}}

func waitOperation(operation *object, timeout time.Duration, reply **object) error {
	var info *object
	if err := operation.query(&asyncInfo, &info); err != nil {
		return err
	}
	defer info.release()
	deadline := time.Now().Add(timeout)
	for {
		var status uint32
		if err := check("Check modem operation", info.call(7, uintptr(unsafe.Pointer(&status)))); err != nil {
			return err
		}
		if status != 0 {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("modem operation timed out; its result is unknown")
		}
		time.Sleep(100 * time.Millisecond)
	}
	return check("Read modem operation result", operation.call(8, uintptr(unsafe.Pointer(reply))))
}
