package main

import (
	"encoding/json"
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"unsafe"
)

func protect(data []byte, decrypt bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty data")
	}
	input := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var output windows.DataBlob
	var err error
	if decrypt {
		err = windows.CryptUnprotectData(&input, nil, nil, 0, nil, 1, &output)
	} else {
		err = windows.CryptProtectData(&input, nil, nil, 0, nil, 1, &output)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(output.Data))))
	return append([]byte(nil), unsafe.Slice(output.Data, output.Size)...), nil
}
func atomicWrite(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".inboxguard-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
func readDatabase(path string) (Database, error) {
	db := defaults()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return db, nil
	}
	if err != nil {
		return db, err
	}
	plain, err := protect(data, true)
	if err == nil {
		err = json.Unmarshal(plain, &db)
	}
	if db.Threads == nil {
		db.Threads = map[string]Thread{}
	}
	if db.Learned == nil {
		db.Learned = map[string]bool{}
	}
	return db, err
}
func saveDatabase(path string, db Database) error {
	data, err := json.Marshal(db)
	if err != nil {
		return err
	}
	data, err = protect(data, false)
	if err != nil {
		return err
	}
	return atomicWrite(path, data)
}
