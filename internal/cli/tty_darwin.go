package cli

import (
	"syscall"
	"unsafe"
)

// isTerminal asks the kernel for terminal settings; only a real terminal has
// them (/dev/null is a character device too, so a mode check is not enough).
func isTerminal(fd uintptr) bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCGETA, uintptr(unsafe.Pointer(&t)))
	return errno == 0
}
