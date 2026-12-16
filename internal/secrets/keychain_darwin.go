//go:build darwin

package secrets

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <string.h>
#include <Security/Security.h>

static CFStringRef bh_str(const char *s) {
	return CFStringCreateWithCString(kCFAllocatorDefault, s, kCFStringEncodingUTF8);
}

// bh_query builds the attributes identifying one generic password item.
static CFMutableDictionaryRef bh_query(const char *service, const char *account) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFStringRef svc = bh_str(service), acct = bh_str(account);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, svc);
	CFDictionarySetValue(q, kSecAttrAccount, acct);
	CFRelease(svc);
	CFRelease(acct);
	return q;
}

static OSStatus bh_add(const char *service, const char *account, const void *data, int len) {
	CFMutableDictionaryRef q = bh_query(service, account);
	CFDataRef d = CFDataCreate(kCFAllocatorDefault, data, len);
	CFDictionarySetValue(q, kSecValueData, d);
	// Never synced to iCloud; readable only while the Mac is unlocked.
	CFDictionarySetValue(q, kSecAttrAccessible, kSecAttrAccessibleWhenUnlockedThisDeviceOnly);
	CFStringRef label = bh_str("Bulkhead secret store key");
	CFDictionarySetValue(q, kSecAttrLabel, label);
	OSStatus st = SecItemAdd(q, NULL);
	CFRelease(label);
	CFRelease(d);
	CFRelease(q);
	return st;
}

// bh_get returns a malloc'd copy of the item's data in *out; the caller frees it.
static OSStatus bh_get(const char *service, const char *account, void **out, int *len) {
	CFMutableDictionaryRef q = bh_query(service, account);
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
	CFTypeRef result = NULL;
	OSStatus st = SecItemCopyMatching(q, &result);
	CFRelease(q);
	if (st != errSecSuccess) {
		return st;
	}
	CFDataRef d = (CFDataRef)result;
	*len = (int)CFDataGetLength(d);
	*out = malloc(*len);
	memcpy(*out, CFDataGetBytePtr(d), *len);
	CFRelease(result);
	return errSecSuccess;
}

static OSStatus bh_delete(const char *service, const char *account) {
	CFMutableDictionaryRef q = bh_query(service, account);
	OSStatus st = SecItemDelete(q);
	CFRelease(q);
	return st;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

const keychainSupported = true

var errKeychainItemNotFound = errors.New("keychain item not found")

func keychainErr(op string, st C.OSStatus) error {
	if st == C.errSecItemNotFound {
		return errKeychainItemNotFound
	}
	msg := "unknown error"
	if s := C.SecCopyErrorMessageString(st, nil); s != 0 {
		buf := make([]byte, 512)
		if C.CFStringGetCString(s, (*C.char)(unsafe.Pointer(&buf[0])), C.CFIndex(len(buf)), C.kCFStringEncodingUTF8) != 0 {
			msg = C.GoString((*C.char)(unsafe.Pointer(&buf[0])))
		}
		C.CFRelease(C.CFTypeRef(s))
	}
	return fmt.Errorf("keychain %s: %s (OSStatus %d)", op, msg, int(st))
}

func keychainSet(service, account string, data []byte) error {
	cs, ca := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	if st := C.bh_add(cs, ca, unsafe.Pointer(&data[0]), C.int(len(data))); st != C.errSecSuccess {
		return keychainErr("add", st)
	}
	return nil
}

func keychainGet(service, account string) ([]byte, error) {
	cs, ca := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	var out unsafe.Pointer
	var n C.int
	if st := C.bh_get(cs, ca, &out, &n); st != C.errSecSuccess {
		return nil, keychainErr("read", st)
	}
	defer C.free(out)
	return C.GoBytes(out, n), nil
}

func keychainDelete(service, account string) error {
	cs, ca := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	if st := C.bh_delete(cs, ca); st != C.errSecSuccess && st != C.errSecItemNotFound {
		return keychainErr("delete", st)
	}
	return nil
}
