//go:build !windows

package main

import (
	"errors"
	"syscall"
)

const accessHint = "ports below 1024 need administrator rights; pick a port like 8080"

func addrInUse(err error) bool    { return errors.Is(err, syscall.EADDRINUSE) }
func accessDenied(err error) bool { return errors.Is(err, syscall.EACCES) }
