package sys

import (
	"encoding/binary"
	"syscall"
	"unsafe"
)

// Constants from <sys/attr.h>; see getattrlist(2).
const (
	attrBitMapCount       = 5
	attrCmnextPrivateSize = 0x00000008
	fsoptNoFollow         = 0x00000001
	fsoptAttrCmnExtended  = 0x00000020
)

// attrList mirrors struct attrlist.
type attrList struct {
	bitmapCount, reserved                 uint16
	common, volume, directory, file, fork uint32
}

// privateSize is how many bytes deleting path would free: blocks it shares
// with an APFS clone are left out. ok is false when the volume cannot tell.
func privateSize(path string) (size int64, ok bool) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return 0, false
	}
	// With fsoptAttrCmnExtended the fork bits select the extended attributes.
	req := attrList{bitmapCount: attrBitMapCount, fork: attrCmnextPrivateSize}
	// Reply: a uint32 total length, then the off_t, packed without padding.
	var buf [12]byte
	_, _, errno := syscall.Syscall6(syscall.SYS_GETATTRLIST,
		uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&req)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		fsoptNoFollow|fsoptAttrCmnExtended, 0)
	if errno != 0 || binary.NativeEndian.Uint32(buf[:4]) != uint32(len(buf)) {
		return 0, false
	}
	return int64(binary.NativeEndian.Uint64(buf[4:])), true
}
