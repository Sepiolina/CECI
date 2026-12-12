//go:build windows

package main

import (
	"errors"
	"syscall"
	"unsafe"
)

// systemMachineID reads HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
// from the 64-bit registry view, with the standard library only.
func systemMachineID() (string, error) {
	const keyWOW6464 = 0x0100
	path, _ := syscall.UTF16PtrFromString(`SOFTWARE\Microsoft\Cryptography`)
	var k syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, path, 0, syscall.KEY_READ|keyWOW6464, &k); err != nil {
		return "", errors.New("cannot read the MachineGuid registry key; pass --machine-id")
	}
	defer syscall.RegCloseKey(k)
	name, _ := syscall.UTF16PtrFromString("MachineGuid")
	buf := make([]uint16, 128)
	n := uint32(len(buf) * 2)
	var typ uint32
	if err := syscall.RegQueryValueEx(k, name, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &n); err != nil || typ != syscall.REG_SZ {
		return "", errors.New("cannot read MachineGuid; pass --machine-id")
	}
	return syscall.UTF16ToString(buf[:n/2]), nil
}
