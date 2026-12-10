package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// A nil leaf means the file did not exist. The parent identity applies
// even to a missing leaf, so directory replacements cannot redirect undo.
type savedFile struct {
	data   []byte
	digest [sha256.Size]byte
	info   os.FileInfo
	dir    os.FileInfo
}

type savedFiles map[string]savedFile

type fileRollback struct {
	before, after savedFiles
}

func (s savedFiles) restoreReporting(stderr io.Writer, expected savedFiles, allowPreviewReplacement bool) {
	if err := s.restore(expected, allowPreviewReplacement); err != nil {
		fmt.Fprintf(stderr, "fastvuln: restore: %v\n", err)
	}
}

func openRollbackDir(path string) (*os.Root, os.FileInfo, error) {
	dir := filepath.Dir(path)
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() {
		return nil, nil, fmt.Errorf("parent is not a directory")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		root.Close()
		return nil, nil, fmt.Errorf("parent directory changed")
	}
	return root, info, nil
}

func readRollbackFile(root *os.Root, name string) ([]byte, os.FileInfo, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("not a regular file")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		return nil, nil, fmt.Errorf("file changed while opening it")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}
	if err := requireRollbackIdentity(root, name, info); err != nil {
		return nil, nil, err
	}
	return data, info, nil
}

func requireRollbackIdentity(root *os.Root, name string, info os.FileInfo) error {
	current, err := root.Lstat(name)
	if info == nil && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info == nil || !current.Mode().IsRegular() || !os.SameFile(info, current) {
		return fmt.Errorf("file identity changed")
	}
	return nil
}

func saveFiles(paths []string) (savedFiles, error) {
	s := savedFiles{}
	for _, path := range paths {
		root, dir, err := openRollbackDir(path)
		if err != nil {
			return nil, fmt.Errorf("snapshot %q: %w", path, err)
		}
		file, err := snapshotFile(root, dir, filepath.Base(path))
		root.Close()
		if err != nil {
			return nil, fmt.Errorf("snapshot %q: %w", path, err)
		}
		s[path] = file
	}
	return s, nil
}

func snapshotFile(root *os.Root, dir os.FileInfo, name string) (savedFile, error) {
	data, info, err := readRollbackFile(root, name)
	return savedFile{data: data, digest: sha256.Sum256(data), info: info, dir: dir}, err
}

// Keep fingerprints rather than a second full set of rollback bytes.
// Missing entries make just those paths unsafe to restore.
func savePreviewFiles(paths []string) (savedFiles, error) {
	s := savedFiles{}
	var errs []error
	for _, path := range paths {
		file, err := saveFiles([]string{path})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		entry := file[path]
		entry.data = nil
		s[path] = entry
	}
	return s, errors.Join(errs...)
}

// Check the judged inputs before handing them to the frozen npm replay.
func (s savedFiles) verifyCurrent() error {
	for path, expected := range s {
		now, err := saveFiles([]string{path})
		if err != nil {
			return err
		}
		current := now[path]
		if (current.info == nil) != (expected.info == nil) ||
			current.info != nil && !os.SameFile(current.info, expected.info) ||
			!os.SameFile(current.dir, expected.dir) || current.digest != expected.digest {
			return fmt.Errorf("%q does not match its post-preview snapshot", path)
		}
	}
	return nil
}

// A post-edit snapshot protects uv remove's final sync from unrelated edits.
// Other uv previews can atomically replace their own files. npm writes in
// place, so its rollback rejects any replacement of an existing file.
func (s savedFiles) restore(expected savedFiles, allowPreviewReplacement bool) error {
	var errs []error
	for path, before := range s {
		after, ok := expected[path]
		var err error
		if expected != nil && !ok {
			err = fmt.Errorf("post-preview state unavailable")
		} else {
			err = restoreFile(path, before, after, expected != nil, allowPreviewReplacement)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%q not rolled back: %w", path, err))
		}
	}
	return errors.Join(errs...)
}

func restoreFile(path string, before, after savedFile, compareAfter, allowPreviewReplacement bool) error {
	root, dir, err := openRollbackDir(path)
	if err != nil {
		return err
	}
	defer root.Close()
	if !os.SameFile(before.dir, dir) {
		return fmt.Errorf("parent directory changed")
	}
	name := filepath.Base(path)
	current, info, err := readRollbackFile(root, name)
	if err != nil {
		return err
	}
	if !allowPreviewReplacement && before.info != nil && (info == nil || !os.SameFile(before.info, info)) {
		return fmt.Errorf("file identity changed during preview")
	}
	digest := sha256.Sum256(current)
	if compareAfter && ((info == nil) != (after.info == nil) ||
		info != nil && !os.SameFile(info, after.info) || !os.SameFile(after.dir, dir) || digest != after.digest) {
		if allowPreviewReplacement {
			return fmt.Errorf("changed after uv remove")
		}
		return fmt.Errorf("changed after npm preview")
	}
	unchanged := func() error {
		body, observed, err := readRollbackFile(root, name)
		if err != nil {
			return err
		}
		if (info == nil) != (observed == nil) || info != nil && !os.SameFile(info, observed) ||
			digest != sha256.Sum256(body) {
			return fmt.Errorf("changed during rollback")
		}
		return nil
	}

	if before.info == nil {
		if info == nil {
			return nil
		}
		if err := unchanged(); err != nil {
			return err
		}
		return root.Remove(name)
	}
	if info != nil && bytes.Equal(current, before.data) {
		return nil
	}

	// Never open the destination for writing. Rename replaces a directory
	// entry without following it, even if the entry races the last Lstat.
	tmp := ".fastvuln-restore-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(tmp) }()
	_, writeErr := f.Write(before.data)
	modeErr := f.Chmod(before.info.Mode().Perm())
	if err := errors.Join(writeErr, modeErr, f.Close()); err != nil {
		return err
	}
	if err := unchanged(); err != nil {
		return err
	}
	return root.Rename(tmp, name)
}
