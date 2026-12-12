package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`
const runValue = "MessagesSurface"
const trayMessage = 0x804d
const iconResource = 1
const (
	showWindow    = 5
	showMaximized = 3
	restoreWindow = 9
)

var (
	desktopUser   = syscall.NewLazyDLL("user32.dll")
	desktopShell  = syscall.NewLazyDLL("shell32.dll")
	desktopKernel = syscall.NewLazyDLL("kernel32.dll")
	activeTray    *tray
	trayProc      = syscall.NewCallback(handleTrayMessage)
)

type iconData struct {
	Size               uint32
	Window             uintptr
	ID, Flags, Message uint32
	Icon               uintptr
	Tip                [128]uint16
	State, StateMask   uint32
	Info               [256]uint16
	Version            uint32
	InfoTitle          [64]uint16
	InfoFlags          uint32
	GUID               [16]byte
	BalloonIcon        uintptr
}
type tray struct {
	data              iconData
	previous          uintptr
	taskbarCreated    uint32
	installed, hidden bool
	maximizeOnShow    bool
}

func createTray(window uintptr) *tray {
	hinst, _, _ := desktopKernel.NewProc("GetModuleHandleW").Call(0)
	icon, _, _ := desktopUser.NewProc("LoadImageW").Call(hinst, iconResource, 1, 0, 0, 0x8040)
	if icon == 0 {
		icon, _, _ = desktopUser.NewProc("LoadIconW").Call(0, 32512)
	}
	data := iconData{Size: uint32(unsafe.Sizeof(iconData{})), Window: window, ID: 1, Flags: 7, Message: trayMessage, Icon: icon}
	tip, _ := syscall.UTF16FromString("Messages")
	copy(data.Tip[:], tip)
	created, _ := syscall.UTF16PtrFromString("TaskbarCreated")
	message, _, _ := desktopUser.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(created)))
	entry := &tray{data: data, taskbarCreated: uint32(message)}
	activeTray = entry
	old, _, _ := desktopUser.NewProc("SetWindowLongPtrW").Call(window, ^uintptr(3), trayProc)
	entry.previous = old
	if old == 0 {
		activeTray = nil
		return nil
	}
	entry.add()
	desktopUser.NewProc("SendMessageW").Call(window, 0x80, 0, icon)
	desktopUser.NewProc("SendMessageW").Call(window, 0x80, 1, icon)
	return entry
}
func (t *tray) notify(command uintptr) bool {
	r, _, _ := desktopShell.NewProc("Shell_NotifyIconW").Call(command, uintptr(unsafe.Pointer(&t.data)))
	return r != 0
}
func (t *tray) add() { t.installed = t.notify(0) }
func (t *tray) remove() {
	if t.installed {
		t.notify(2)
		t.installed = false
	}
}
func (t *tray) hide() { desktopUser.NewProc("ShowWindow").Call(t.data.Window, 0); t.hidden = true }
func (t *tray) show() {
	mode := uintptr(showWindow)
	if t.maximizeOnShow {
		mode = showMaximized
		t.maximizeOnShow = false
	} else if minimized, _, _ := desktopUser.NewProc("IsIconic").Call(t.data.Window); minimized != 0 {
		mode = restoreWindow
	}
	desktopUser.NewProc("ShowWindow").Call(t.data.Window, mode)
	desktopUser.NewProc("SetForegroundWindow").Call(t.data.Window)
	t.hidden = false
}
func trayLabel(s string) *uint16 { u, _ := syscall.UTF16PtrFromString(s); return u }
func (t *tray) menu() {
	menu, _, _ := desktopUser.NewProc("CreatePopupMenu").Call()
	if menu == 0 {
		return
	}
	defer desktopUser.NewProc("DestroyMenu").Call(menu)
	appendMenu := desktopUser.NewProc("AppendMenuW")
	appendMenu.Call(menu, 0, 1, uintptr(unsafe.Pointer(trayLabel("Open Messages"))))
	appendMenu.Call(menu, 0x800, 0, 0)
	appendMenu.Call(menu, 0, 2, uintptr(unsafe.Pointer(trayLabel("Exit"))))
	var point [2]int32
	desktopUser.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&point)))
	desktopUser.NewProc("SetForegroundWindow").Call(t.data.Window)
	command, _, _ := desktopUser.NewProc("TrackPopupMenu").Call(menu, 0x182, uintptr(point[0]), uintptr(point[1]), 0, t.data.Window, 0)
	desktopUser.NewProc("PostMessageW").Call(t.data.Window, 0, 0, 0)
	if command == 1 {
		t.show()
	}
	if command == 2 {
		t.remove()
		desktopUser.NewProc("PostMessageW").Call(t.data.Window, 0x10, 0, 0)
	}
}
func handleTrayMessage(window uintptr, message uint32, wparam, lparam uintptr) uintptr {
	t := activeTray
	if t != nil {
		switch {
		case message == t.taskbarCreated && message != 0:
			t.add()
			if !t.installed && t.hidden {
				t.show()
			}
			return 0
		case message == trayMessage:
			switch lparam & 0xffff {
			case 0x202, 0x203:
				t.show()
			case 0x205, 0x7b:
				t.menu()
			}
			return 0
		case message == 0x10 && t.installed:
			t.hide()
			return 0
		case message == 2:
			t.remove()
		}
		result, _, _ := desktopUser.NewProc("CallWindowProcW").Call(t.previous, window, uintptr(message), wparam, lparam)
		return result
	}
	r, _, _ := desktopUser.NewProc("DefWindowProcW").Call(window, uintptr(message), wparam, lparam)
	return r
}
func startupCommand() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	local := os.Getenv("LOCALAPPDATA")
	if local == "" || !strings.EqualFold(filepath.Clean(executable), filepath.Join(local, "Programs", "Messages", "Messages.exe")) {
		return "", errors.New("Install Messages before enabling Start with Windows.")
	}
	return fmt.Sprintf("\"%s\" --startup", executable), nil
}
func startupEnabled() bool {
	command, err := startupCommand()
	if err != nil {
		return false
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	current, _, err := key.GetStringValue(runValue)
	return err == nil && strings.EqualFold(current, command)
}
func setStartup(enabled bool) error {
	var command string
	if enabled {
		var err error
		command, err = startupCommand()
		if err != nil {
			return err
		}
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if enabled {
		return key.SetStringValue(runValue, command)
	}
	if err = key.DeleteValue(runValue); errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}
