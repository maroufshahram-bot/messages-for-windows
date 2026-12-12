package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	webview "github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

//go:embed ui.html
var page string

//go:embed assets/vazirmatn.ttf
var persianFont []byte

type request struct {
	Action   string
	Peer     string
	ID       string
	IDs      []string
	Value    string
	Body     string
	Pass     string
	Data     string
	Sections []string
	Settings Settings
}
type viewState struct {
	Startup        bool
	USSDNeedsReply bool
	Messages       []SMS
	Threads        map[string]Thread
	Settings       Settings
	Vault          bool
	LockedCount    int
	HasPIN         bool
	Listening      bool
	Busy           bool
	Status         string
	Revision       uint64
	USSD           string
	SendOK         uint64
	SentPeer       string
	SentBody       string
}
type appState struct {
	ussdNeedsReply     bool
	schedule           backupSchedule
	sendOK             uint64
	sentPeer, sentBody string
	pinRetry           time.Time
	failedPIN          int
	sync.Mutex
	db         Database
	path       string
	vaultUntil time.Time
	listening  bool
	busy       bool
	status     string
	revision   uint64
	ussd       string
	work       chan request
	done       chan struct{}
	stop       chan struct{}
}

func randomID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
func (a *appState) save() error {
	cutoff := time.Now().AddDate(0, 0, -30)
	kept := a.db.Messages[:0]
	for _, sms := range a.db.Messages {
		if sms.Deleted.IsZero() || sms.Deleted.After(cutoff) {
			kept = append(kept, sms)
		}
	}
	a.db.Messages = kept
	a.revision++
	return saveDatabase(a.path, a.db)
}
func (a *appState) vault() bool { return time.Now().Before(a.vaultUntil) }
func (a *appState) snapshot() viewState {
	out := viewState{Startup: startupEnabled(), USSDNeedsReply: a.ussdNeedsReply, SendOK: a.sendOK, SentPeer: a.sentPeer, SentBody: a.sentBody, Messages: []SMS{}, Threads: map[string]Thread{}, Settings: a.db.Settings, Vault: a.vault(), HasPIN: a.db.PIN != "", Listening: a.listening, Busy: a.busy, Status: a.status, Revision: a.revision, USSD: a.ussd}
	for key, t := range a.db.Threads {
		if t.Locked {
			out.LockedCount++
			if !out.Vault {
				continue
			}
		}
		out.Threads[key] = t
	}
	for _, m := range a.db.Messages {
		if a.db.Threads[m.Peer].Locked && !out.Vault {
			continue
		}
		out.Messages = append(out.Messages, m)
	}
	if a.db.Threads[out.SentPeer].Locked && !out.Vault {
		out.SentPeer, out.SentBody = "", ""
	}
	return out
}
func createPIN(pass string) (string, error) {
	if len(pass) != 6 || !digits.MatchString(pass) || digits.FindString(pass) != pass {
		return "", errors.New("Use a six-digit PIN.")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, pass, salt, 350000, 32)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(append(salt, key...)), nil
}
func verifyPIN(stored, pass string) bool {
	data, err := hex.DecodeString(stored)
	if err != nil || len(data) != 48 || len(pass) != 6 {
		return false
	}
	key, err := pbkdf2.Key(sha256.New, pass, data[:16], 350000, 32)
	return err == nil && subtle.ConstantTimeCompare(key, data[16:]) == 1
}
func (a *appState) rpc(r request) (any, error) {
	switch r.Action {
	case "windows-contacts":
		return windowsContacts()
	case "installed-fonts":
		return installedFonts()
	}
	a.Lock()
	defer a.Unlock()
	peer := peerKey(r.Peer)
	t := a.db.Threads[peer]
	if t.Locked && !a.vault() {
		return nil, errors.New("Unlock this conversation first.")
	}
	switch r.Action {
	case "state":
		return a.snapshot(), nil
	case "send", "probe", "listen", "ussd", "ussd-close":
		if a.busy && r.Action != "ussd-close" {
			return nil, errors.New("The modem is busy.")
		}
		if r.Action == "send" {
			dst := numberForSend(r.Peer)
			if t.Number != "" {
				dst = t.Number
			}
			if r.Value != "" {
				if peerKey(r.Value) != peer {
					return nil, errors.New("The dialed number does not match the selected conversation.")
				}
				dst = numberForSend(r.Value)
			}
			if !numberRx.MatchString(dst) || strings.TrimSpace(r.Body) == "" || len([]rune(r.Body)) > 1200 {
				return nil, errors.New("Enter a phone number and a message up to 1,200 characters.")
			}
			r.Value = dst
		}
		select {
		case a.work <- r:
			a.busy = true
			if r.Action == "ussd" {
				a.ussd = ""
			}
			a.status = "Working…"
			a.revision++
			return true, nil
		default:
			return nil, errors.New("The modem is busy.")
		}
	case "vault":
		if r.Value == "close" {
			a.vaultUntil = time.Time{}
			a.revision++
			return true, nil
		}
		if a.db.PIN == "" {
			pin, err := createPIN(r.Pass)
			if err != nil {
				return nil, err
			}
			a.db.PIN = pin
		} else {
			if time.Now().Before(a.pinRetry) {
				return nil, errors.New("Too many PIN attempts. Wait 30 seconds.")
			}
			if !verifyPIN(a.db.PIN, r.Pass) {
				a.failedPIN++
				if a.failedPIN >= 5 {
					a.pinRetry = time.Now().Add(30 * time.Second)
					a.failedPIN = 0
				}
				return nil, errors.New("Incorrect PIN.")
			}
			a.failedPIN = 0
		}
		a.vaultUntil = time.Now().Add(5 * time.Minute)
	case "startup":
		if err := setStartup(r.Value == "on"); err != nil {
			return nil, err
		}
		a.revision++
		return true, nil
	case "release-legacy":
		if a.db.PIN == "" {
			return nil, errors.New("No legacy PIN is configured.")
		}
		if time.Now().Before(a.pinRetry) {
			return nil, errors.New("Too many PIN attempts. Wait 30 seconds.")
		}
		if !verifyPIN(a.db.PIN, r.Pass) {
			a.failedPIN++
			if a.failedPIN >= 5 {
				a.pinRetry = time.Now().Add(30 * time.Second)
				a.failedPIN = 0
			}
			return nil, errors.New("Incorrect PIN.")
		}
		for id, t := range a.db.Threads {
			if t.Locked {
				t.Locked = false
				a.db.Threads[id] = t
			}
		}
		a.db.PIN = ""
		a.vaultUntil = time.Time{}
	case "open-link":
		u, err := url.ParseRequestURI(r.Value)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, errors.New("Unsupported link.")
		}
		return true, openExternal(u.String())
	case "settings":
		allowed := func(value, options string) bool {
			return strings.Contains("|"+options+"|", "|"+value+"|") && value != ""
		}
		s := r.Settings
		s.ResumeListener = a.db.Settings.ResumeListener
		if !allowed(s.Theme, "midnight|light|sky|mint|lilac|sand") || !allowed(s.Font, "small|medium|large") || !allowed(s.Language, "fa|en") || !allowed(s.Spam, "off|standard|strict") {
			return nil, errors.New("Invalid settings.")
		}
		for _, value := range []string{s.Accent, s.ChatBackground, s.Incoming, s.Outgoing} {
			if value != "" && (len(value) != 7 || value[0] != '#') {
				return nil, errors.New("Invalid color.")
			}
			if value != "" {
				if _, err := hex.DecodeString(value[1:]); err != nil {
					return nil, err
				}
			}
		}
		a.db.Settings = s
	case "scan":
		for i, sms := range a.db.Messages {
			if !sms.Out && sms.Deleted.IsZero() && (!a.db.Threads[sms.Peer].Locked || a.vault()) && sms.Reason != "reported" && sms.Reason != "restored" {
				sms.Class, sms.Reason = classify(a.db, sms.Peer, sms.Body)
				a.db.Messages[i] = sms
			}
		}
	case "inspect":
		class, reason := classify(a.db, peer, r.Body)
		return []string{class, reason}, nil
	case "forget":
		a.db.Learned = map[string]bool{}
	case "backup":
		return a.backup(r)
	case "backup-schedule":
		value, err := strconv.Atoi(r.Value)
		if err != nil || (value != 0 && value != 1 && value != 7 && value != 30) {
			return nil, errors.New("Invalid backup interval.")
		}
		schedule := backupSchedule{Days: value, Last: time.Now(), Sections: r.Sections, Pass: r.Pass}
		if value != 0 {
			if _, err := a.backup(r); err != nil {
				return nil, err
			}
		} else {
			schedule.Pass = ""
			schedule.Sections = nil
		}
		if err := a.writeSchedule(schedule); err != nil {
			return nil, err
		}
		a.schedule = schedule
		a.db.Settings.BackupDays = value
	case "restore":
		if err := a.restore(r); err != nil {
			return nil, err
		}
	case "thread":
		if peer == "" {
			return nil, errors.New("Choose a conversation.")
		}
		switch r.Value {
		case "pin":
			t.Pinned = !t.Pinned
		case "mute":
			t.Muted = !t.Muted
		case "archive":
			t.Archived = !t.Archived
		case "lock":
			if a.db.PIN == "" || !a.vault() {
				return nil, errors.New("Open the vault with a PIN first.")
			}
			t.Locked = !t.Locked
		case "trust", "block", "reset-trust":
			t.Trust = map[string]string{"trust": "trusted", "block": "blocked"}[r.Value]
			for i, m := range a.db.Messages {
				if m.Peer == peer && !m.Out && m.Deleted.IsZero() {
					if t.Trust == "blocked" {
						m.Class, m.Reason = "spam", "blocked"
					} else if m.Class == "spam" || m.Class == "review" {
						delete(a.db.Learned, digest(m.Body))
						m.Class, m.Reason = "inbox", "restored"
					}
					a.db.Messages[i] = m
				}
			}
			if t.Trust == "blocked" {
				t.Category = ""
			}
		case "personal", "bank", "uncategorized":
			t.Category = r.Value
			if r.Value == "uncategorized" {
				t.Category = ""
			}
		case "rename":
			t.Name = strings.TrimSpace(r.Body)
		case "draft":
			t.Draft = r.Body
			if r.Data != "" && peerKey(r.Data) == peer && numberRx.MatchString(numberForSend(r.Data)) {
				t.Number = numberForSend(r.Data)
			}
		case "not-spam":
			t.Archived = false
			if t.Trust == "blocked" {
				t.Trust = ""
			}
			for i, m := range a.db.Messages {
				if m.Peer == peer && m.Class == "spam" && m.Deleted.IsZero() {
					a.db.Messages[i] = a.changeMessage(m, "inbox")
				}
			}
		case "read", "unread", "trash", "restore", "spam":
			for i, m := range a.db.Messages {
				if m.Peer == peer {
					a.db.Messages[i] = a.changeMessage(m, r.Value)
				}
			}
		default:
			return nil, errors.New("Unknown conversation action.")
		}
		a.db.Threads[peer] = t
	case "thread-batch":
		peers := map[string]bool{}
		for _, peer := range r.IDs {
			if t := a.db.Threads[peer]; t.Locked && !a.vault() {
				continue
			}
			peers[peer] = true
		}
		switch r.Value {
		case "archive":
			for peer := range peers {
				t := a.db.Threads[peer]
				t.Archived = true
				a.db.Threads[peer] = t
			}
		case "read", "trash", "restore":
			for i, m := range a.db.Messages {
				if peers[m.Peer] {
					a.db.Messages[i] = a.changeMessage(m, r.Value)
				}
			}
		default:
			return nil, errors.New("Unknown bulk action.")
		}
	case "message":
		IDs := map[string]bool{}
		for _, id := range r.IDs {
			IDs[id] = true
		}
		if r.ID != "" {
			IDs[r.ID] = true
		}
		for i, m := range a.db.Messages {
			if IDs[m.ID] && (!a.db.Threads[m.Peer].Locked || a.vault()) {
				a.db.Messages[i] = a.changeMessage(m, r.Value)
			}
		}
	default:
		return nil, errors.New("Unknown action.")
	}
	return true, a.save()
}
func (a *appState) changeMessage(m SMS, action string) SMS {
	switch action {
	case "read":
		m.Read = true
	case "unread":
		if !m.Out {
			m.Read = false
		}
	case "star":
		m.Star = !m.Star
	case "trash":
		if m.Deleted.IsZero() {
			m.Deleted = time.Now()
		}
	case "restore":
		m.Deleted = time.Time{}
	case "spam":
		if !m.Out {
			if p := digest(m.Body); p != "" {
				a.db.Learned[p] = true
			}
			m.Class, m.Reason = "spam", "reported"
		}
	case "inbox":
		delete(a.db.Learned, digest(m.Body))
		m.Class, m.Reason = "inbox", "restored"
	}
	return m
}
func numberForSend(value string) string {
	return strings.NewReplacer(" ", "", "-", "", ")", "", "(", "").Replace(normalize(value))
}

type backupPayload struct {
	Messages []SMS
	Threads  map[string]Thread
	Settings *Settings
	Learned  map[string]bool
}

func (a *appState) backup(r request) (any, error) {
	if len(r.Pass) < 8 {
		return nil, errors.New("Use a backup password with at least eight characters.")
	}
	var p backupPayload
	for _, section := range r.Sections {
		switch section {
		case "messages":
			p.Messages = []SMS{}
			for _, sms := range a.db.Messages {
				if a.vault() || !a.db.Threads[sms.Peer].Locked {
					p.Messages = append(p.Messages, sms)
				}
			}
		case "settings":
			s := a.db.Settings
			p.Settings = &s
		case "learned":
			p.Learned = a.db.Learned
		case "organization":
			p.Threads = map[string]Thread{}
			for k, t := range a.db.Threads {
				if t.Locked && !a.vault() {
					continue
				}
				t.Draft = ""
				p.Threads[k] = t
			}
		}
	}
	if p.Messages == nil && p.Settings == nil && p.Learned == nil && p.Threads == nil {
		return nil, errors.New("Select at least one backup section.")
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if len(plain) > 8<<20 {
		return nil, errors.New("Backup exceeds the 8 MB preview limit.")
	}
	encrypted, err := encryptedBackup(plain, r.Pass)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.EncodeToString(encrypted), nil
}
func (a *appState) restore(r request) error {
	if len(r.Data) > 12<<20 {
		return errors.New("Backup exceeds the preview limit.")
	}
	data, err := base64.StdEncoding.DecodeString(r.Data)
	if err != nil {
		return err
	}
	plain, err := decryptedBackup(data, r.Pass)
	if err != nil {
		return err
	}
	var p backupPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return err
	}
	for id, thread := range p.Threads {
		if !thread.Locked {
			continue
		}
		if r.Value != "import-unlocked" {
			return errors.New("This backup contains locked conversations. Select the option to restore them as ordinary chats.")
		}
		thread.Locked = false
		p.Threads[id] = thread
	}
	seen := map[string]bool{}
	for _, sms := range a.db.Messages {
		seen[sms.ID] = true
	}
	for k, t := range p.Threads {
		if _, ok := a.db.Threads[k]; ok {
			continue
		}
		a.db.Threads[k] = t
	}
	for _, sms := range p.Messages {
		if sms.ID != "" && sms.Peer != "" && !seen[sms.ID] {
			a.db.Messages = append(a.db.Messages, sms)
			seen[sms.ID] = true
		}
	}
	for k, v := range p.Learned {
		if v {
			a.db.Learned[k] = true
		}
	}
	if p.Settings != nil {
		p.Settings.ResumeListener = a.db.Settings.ResumeListener
		a.db.Settings = *p.Settings
	}
	return nil
}
func openExternal(link string) error {
	shell := syscall.NewLazyDLL("shell32.dll")
	verb, _ := syscall.UTF16PtrFromString("open")
	target, err := syscall.UTF16PtrFromString(link)
	if err != nil {
		return err
	}
	r, _, _ := shell.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(target)), 0, 0, 1)
	if r <= 32 {
		return errors.New("Windows could not open this link.")
	}
	return nil
}
func (a *appState) received(item receivedSMS) {
	a.Lock()
	defer a.Unlock()
	if item.problem != "" && item.body == "" {
		a.status = item.problem
		a.revision++
		return
	}
	peer := peerKey(item.sender)
	if peer == "" {
		peer = "unknown"
	}
	if n := numberForSend(item.sender); numberRx.MatchString(n) {
		t := a.db.Threads[peer]
		if t.Number == "" {
			t.Number = n
			a.db.Threads[peer] = t
		}
	}
	class, reason := classify(a.db, peer, item.body)
	thread := a.db.Threads[peer]
	alert := a.db.Settings.Sound && class != "spam" && class != "promo" && !thread.Locked && !thread.Muted
	a.db.Messages = append(a.db.Messages, SMS{ID: randomID(), Peer: peer, Body: item.body, At: time.Now(), Class: class, Reason: reason})
	if err := a.save(); err != nil {
		a.status = "SMS received, but local save failed: " + err.Error()
	} else if item.problem != "" {
		a.status = "SMS received · " + item.problem
	} else {
		a.status = "SMS received."
	}
	if alert {
		syscall.NewLazyDLL("user32.dll").NewProc("MessageBeep").Call(0x40)
	}
}
func (a *appState) runTransport() {
	defer close(a.stop)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hr, _, _ := winrt.NewProc("RoInitialize").Call(1)
	initErr := check("Initialize WinRT", hr)
	if initErr == nil {
		defer winrt.NewProc("RoUninitialize").Call()
	}
	var l *listener
	var ussd *object
	defer func() {
		if l != nil {
			_ = l.close()
		}
		closeUSSD(ussd)
	}()
	for {
		select {
		case <-a.done:
			return
		case item := <-incoming:
			a.received(item)
		case r := <-a.work:
			status, err := "", initErr
			var ussdReply string
			if err == nil {
				switch r.Action {
				case "probe":
					status, err = probe()
				case "listen":
					if l == nil {
						l, err = registerListener()
						status = "Listening for new SMS."
					} else {
						err = l.close()
						l = nil
						status = "SMS listener stopped."
					}
				case "send":
					err = sendSMS(r.Value, r.Body)
					status = "SMS accepted by the modem. Delivery unconfirmed."
				case "ussd":
					ussdReply, err = runUSSD(&ussd, r.Value)
				case "ussd-close":
					closeUSSD(ussd)
					ussd = nil
					ussdReply = "Session closed."
				}
			}
			a.Lock()
			a.listening = l != nil
			if r.Action == "listen" && err == nil {
				a.db.Settings.ResumeListener = a.listening
				if saveErr := a.save(); saveErr != nil {
					status += " Could not save listener preference."
				}
			}
			a.busy = false
			if r.Action == "send" && err == nil {
				peer := peerKey(r.Peer)
				a.sendOK++
				a.sentPeer, a.sentBody = peer, r.Body
				t := a.db.Threads[peer]
				t.Number = r.Value
				if t.Draft == r.Body {
					t.Draft = ""
				}
				a.db.Threads[peer] = t
				a.db.Messages = append(a.db.Messages, SMS{ID: randomID(), Peer: peer, Body: r.Body, At: time.Now(), Out: true, Read: true, Class: "inbox"})
				if saveErr := a.save(); saveErr != nil {
					status += " Local history could not be saved."
				}
			}
			if err != nil {
				status = err.Error()
			}
			if r.Action == "ussd" || r.Action == "ussd-close" {
				a.ussdNeedsReply = ussd != nil
				if err != nil {
					ussdReply = err.Error()
				}
				a.ussd = ussdReply
			}
			if status != "" {
				a.status = status
			}
			a.revision++
			a.Unlock()
		}
	}
}

type backupSchedule struct {
	Days     int
	Last     time.Time
	Sections []string
	Pass     string
}

func (a *appState) schedulePath() string {
	return filepath.Join(filepath.Dir(a.path), "backup-schedule.dat")
}
func (a *appState) writeSchedule(schedule backupSchedule) error {
	plain, err := json.Marshal(schedule)
	if err != nil {
		return err
	}
	encrypted, err := protect(plain, false)
	if err != nil {
		return err
	}
	return atomicWrite(a.schedulePath(), encrypted)
}
func (a *appState) loadSchedule() error {
	data, err := os.ReadFile(a.schedulePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	plain, err := protect(data, true)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, &a.schedule)
}
func (a *appState) doScheduledBackup() error {
	a.Lock()
	defer a.Unlock()
	s := a.schedule
	if s.Days == 0 || time.Now().Before(s.Last.AddDate(0, 0, s.Days)) {
		return nil
	}
	// Background jobs do not export the contents of locked conversations.
	vault := a.vaultUntil
	a.vaultUntil = time.Time{}
	encoded, err := a.backup(request{Pass: s.Pass, Sections: s.Sections})
	a.vaultUntil = vault
	if err != nil {
		return err
	}
	data, err := base64.StdEncoding.DecodeString(encoded.(string))
	if err != nil {
		return err
	}
	dir := filepath.Join(filepath.Dir(a.path), "Backups")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	name := time.Now().Format("20060102-150405") + ".igw"
	if err = atomicWrite(filepath.Join(dir, name), data); err != nil {
		return err
	}
	s.Last = time.Now()
	if err = a.writeSchedule(s); err != nil {
		return err
	}
	a.schedule = s
	files, _ := filepath.Glob(filepath.Join(dir, "*.igw"))
	sort.Strings(files)
	if len(files) > 3 {
		for _, old := range files[:len(files)-3] {
			_ = os.Remove(old)
		}
	}
	return nil
}
func (a *appState) backupLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if err := a.doScheduledBackup(); err != nil {
			a.Lock()
			a.status = "Automatic backup failed: " + err.Error()
			a.revision++
			a.Unlock()
		}
		select {
		case <-a.done:
			return
		case <-ticker.C:
		}
	}
}
func alertStartup(s string) {
	msg, _ := syscall.UTF16PtrFromString(s)
	title, _ := syscall.UTF16PtrFromString("Messages")
	syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(msg)), uintptr(unsafe.Pointer(title)), 16)
}
func main() {
	runtime.LockOSThread()
	name, _ := windows.UTF16PtrFromString("Local\\InboxGuard.Desktop.Preview")
	instance, err := windows.CreateMutex(nil, false, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if instance != 0 {
			windows.CloseHandle(instance)
		}
		title, _ := syscall.UTF16PtrFromString("Messages")
		className, _ := syscall.UTF16PtrFromString("webview")
		h, _, _ := desktopUser.NewProc("FindWindowW").Call(uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(title)))
		if h != 0 {
			desktopUser.NewProc("PostMessageW").Call(h, trayMessage, 0, 0x203)
		} else if len(os.Args) < 2 || os.Args[1] != "--startup" {
			alertStartup("Messages or an earlier InboxGuard version is already open.")
		}
		return
	}
	if err != nil {
		alertStartup(err.Error())
		return
	}
	defer windows.CloseHandle(instance)
	root, err := os.UserConfigDir()
	if err != nil {
		alertStartup(err.Error())
		return
	}
	dir := filepath.Join(root, "InboxGuardDesktop")
	if err = os.MkdirAll(dir, 0700); err != nil {
		alertStartup(err.Error())
		return
	}
	path := filepath.Join(dir, "messages.dat")
	db, err := readDatabase(path)
	if err != nil {
		alertStartup(fmt.Sprintf("The local message store could not be opened. %v", err))
		return
	}
	a := &appState{db: db, path: path, work: make(chan request, 1), done: make(chan struct{}), stop: make(chan struct{}), status: "Ready to connect"}
	if err := a.loadSchedule(); err != nil {
		a.status = "Backup schedule unavailable: " + err.Error()
	}
	a.db.Settings.BackupDays = a.schedule.Days
	w := webview.NewWithOptions(webview.WebViewOptions{DataPath: filepath.Join(dir, "WebView"), WindowOptions: webview.WindowOptions{Title: "Messages", Width: 1130, Height: 740, IconId: iconResource, Center: true}})
	if w == nil {
		alertStartup("Microsoft Edge WebView2 Runtime is required.")
		return
	}
	defer w.Destroy()
	hwnd := uintptr(w.Window())
	tray := createTray(hwnd)
	if tray != nil {
		defer tray.remove()
	}
	if tray != nil && tray.installed && len(os.Args) > 1 && os.Args[1] == "--startup" {
		tray.maximizeOnShow = true
		tray.hide()
	} else {
		desktopUser.NewProc("ShowWindow").Call(hwnd, showMaximized)
	}
	if err := w.Bind("native", a.rpc); err != nil {
		alertStartup(err.Error())
		return
	}
	w.SetHtml(strings.Replace(page, "__VAZIR__", base64.StdEncoding.EncodeToString(persianFont), 1))
	if db.Settings.ResumeListener {
		a.work <- request{Action: "listen"}
		a.busy = true
	}
	go a.runTransport()
	go a.backupLoop()
	a.Lock()
	_ = a.save()
	a.Unlock()
	w.Run()
	close(a.done)
	select {
	case <-a.stop:
	case <-time.After(2 * time.Second):
	}
}
