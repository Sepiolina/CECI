//go:build windows

package main

import (
	"errors"
	"syscall"
)

// Winsock error codes; Go reports them as syscall.Errno.
const (
	wsaEACCES     = 10013
	wsaEADDRINUSE = 10048
)

const accessHint = "Windows reserves or blocks this port (see `netsh int ipv4 show excludedportrange protocol=tcp`); pick another port such as 8080"

func addrInUse(err error) bool {
	var e syscall.Errno
	return errors.As(err, &e) && e == wsaEADDRINUSE
}

func accessDenied(err error) bool {
	var e syscall.Errno
	return errors.As(err, &e) && e == wsaEACCES
}
