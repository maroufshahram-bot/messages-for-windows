package main

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func windowsContacts() ([]contactRecipient, error) {
	out := []contactRecipient{}
	root, err := windows.KnownFolderPath(windows.FOLDERID_Contacts, 0x4000) // KF_FLAG_DONT_VERIFY.
	if err != nil {
		return nil, err
	}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if path == root && !errors.Is(walkErr, fs.ErrNotExist) {
				return walkErr
			}
			return nil
		}
		extension := filepath.Ext(path)
		if !entry.Type().IsRegular() || !strings.EqualFold(extension, ".contact") {
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, 8<<20))
		if err == nil {
			out = append(out, readContact(data, strings.TrimSuffix(entry.Name(), extension))...)
		}
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, err
}

type gdiLogFont struct {
	Metrics [5]int32
	Flags   [8]byte
	Family  [32]uint16
}

type fontLists struct {
	Persian []string
	English []string
}

var (
	enumerateFonts = syscall.NewLazyDLL("gdi32.dll").NewProc("EnumFontFamiliesExW")
	fontLock       sync.Mutex
	fontsByCharset map[byte]map[string]string
	fontCallback   = syscall.NewCallback(collectFont)
)

func collectFont(address, _, _, _ uintptr) uintptr {
	font := (*gdiLogFont)(unsafe.Pointer(address))
	fonts := fontsByCharset[font.Flags[3]]
	name := windows.UTF16ToString(font.Family[:])
	if fonts != nil && name != "" && !strings.HasPrefix(name, "@") {
		fonts[strings.ToLower(name)] = name
	}
	return 1
}

func installedFonts() (fontLists, error) {
	fontLock.Lock()
	defer fontLock.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dc, _, err := desktopUser.NewProc("GetDC").Call(0)
	if dc == 0 {
		return fontLists{}, err
	}
	defer desktopUser.NewProc("ReleaseDC").Call(0, dc)

	const english, arabic = 0, 178 // ANSI_CHARSET and ARABIC_CHARSET.
	fontsByCharset = map[byte]map[string]string{english: {}, arabic: {}}
	defer func() { fontsByCharset = nil }()
	for _, charset := range []byte{english, arabic} {
		query := gdiLogFont{}
		query.Flags[3] = charset
		enumerateFonts.Call(dc, uintptr(unsafe.Pointer(&query)), fontCallback, 0, 0)
	}
	sorted := func(fonts map[string]string) []string {
		out := make([]string, 0, len(fonts))
		for _, name := range fonts {
			out = append(out, name)
		}
		sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
		return out
	}
	return fontLists{Persian: sorted(fontsByCharset[arabic]), English: sorted(fontsByCharset[english])}, nil
}
