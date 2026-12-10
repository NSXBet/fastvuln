package events

import (
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const shareLog = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

func openLogDirectory(path string, create bool) (logDirectory, error) {
	if path == "" {
		return logDirectory{}, os.ErrNotExist
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return logDirectory{}, err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return logDirectory{}, err
	}
	open := func() (windows.Handle, error) {
		return windows.CreateFile(name, windows.FILE_GENERIC_READ, shareLog, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	}
	h, err := open()
	if create && errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return logDirectory{}, err
		}
		sd, err := privateLogSecurity()
		if err != nil {
			return logDirectory{}, err
		}
		sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		if err := windows.CreateDirectory(name, &sa); err != nil && !errors.Is(err, os.ErrExist) {
			return logDirectory{}, err
		}
		h, err = open()
	}
	if err != nil {
		return logDirectory{}, err
	}
	if err := checkLogHandle(h, true); err != nil {
		_ = windows.CloseHandle(h)
		return logDirectory{}, err
	}
	return logDirectory{os.NewFile(uintptr(h), path)}, nil
}

func privateLogSecurity() (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid.String()
	return windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + sid + ")")
}

func checkLogHandle(h windows.Handle, dir bool) error {
	var st windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &st); err != nil {
		return err
	}
	if st.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(st.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir ||
		!dir && st.NumberOfLinks != 1 {
		return errUnsafeEntry
	}
	typ, err := windows.GetFileType(h)
	if err != nil || typ != windows.FILE_TYPE_DISK {
		return errUnsafeEntry
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(user.User.Sid) {
		return errUnsafeEntry
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errUnsafeEntry
	}
	// Administrators and SYSTEM can bypass ACLs, as root can on Unix.
	// Refuse unfamiliar allow ACEs rather than guessing at their scope.
	disallowed := windows.ACCESS_MASK(windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.MAXIMUM_ALLOWED |
		windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES |
		windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | 0x40) // FILE_DELETE_CHILD
	if !dir {
		disallowed |= windows.GENERIC_READ | windows.FILE_READ_DATA
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errUnsafeEntry
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Mask&disallowed != 0 && !sid.Equals(owner) &&
			!sid.IsWellKnown(windows.WinLocalSystemSid) && !sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return errUnsafeEntry
		}
	}
	return nil
}

func (d logDirectory) openFile(name string, write bool) (*os.File, error) {
	access, disposition := uint32(windows.FILE_GENERIC_READ), uint32(windows.FILE_OPEN)
	if write {
		access |= windows.FILE_GENERIC_WRITE
		disposition = windows.FILE_OPEN_IF
	}
	return d.openRelative(name, access, disposition)
}

func (d logDirectory) openRelative(name string, access, disposition uint32) (*os.File, error) {
	path, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	oa := windows.OBJECT_ATTRIBUTES{
		Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: windows.Handle(d.Fd()),
		ObjectName: path, Attributes: windows.OBJ_CASE_INSENSITIVE,
	}
	if disposition == windows.FILE_OPEN_IF {
		oa.SecurityDescriptor, err = privateLogSecurity()
		if err != nil {
			return nil, err
		}
	}
	var h windows.Handle
	var ioState windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access, &oa, &ioState, nil, windows.FILE_ATTRIBUTE_NORMAL, shareLog, disposition,
		windows.FILE_OPEN_REPARSE_POINT|windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		if status, ok := err.(windows.NTStatus); ok {
			return nil, status.Errno()
		}
		return nil, err
	}
	if err := checkLogHandle(h, false); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), name), nil
}

func (d logDirectory) fileState(name string) (entryState, error) {
	f, err := d.openFile(name, false)
	if err != nil {
		return entryState{}, err
	}
	defer f.Close() //nolint:errcheck // read only
	st, err := f.Stat()
	if err != nil {
		return entryState{}, err
	}
	return entryState{st.Size(), st.ModTime()}, nil
}

func (d logDirectory) removeFile(name string) error {
	f, err := d.openRelative(name, windows.FILE_GENERIC_READ|windows.DELETE, windows.FILE_OPEN)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // closing releases the delete-pending handle
	remove := byte(1)
	return windows.SetFileInformationByHandle(windows.Handle(f.Fd()), windows.FileDispositionInfo, &remove, 1)
}

func lockFile(f *os.File, try bool) error {
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK)
	if try {
		flags |= windows.LOCKFILE_FAIL_IMMEDIATELY
	}
	// Windows byte locks are mandatory. Lock a byte beyond the contents
	// so readers never conflict and writers can read with their own handle.
	lock := windows.Overlapped{OffsetHigh: 1}
	return windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, &lock)
}

func writeOnce(f *os.File, line []byte) (int, error) {
	var n uint32
	err := windows.WriteFile(windows.Handle(f.Fd()), line, &n, nil)
	return int(n), err
}
