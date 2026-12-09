package main

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// uv generates launchers during install and records them alongside the
// distribution. The entry point declaration alone cannot bind bin/name.
func uvVerifyLauncher(root, owner, bin string) (string, error) {
	refuse := func() (string, error) {
		return "", runnerRefusal("uv console script does not match its owner's RECORD")
	}
	target, err := runnerLocalPath(root, bin)
	if err != nil {
		return refuse()
	}
	physical, err := filepath.EvalSymlinks(root)
	if err != nil || target != filepath.Join(physical, "bin", filepath.Base(bin)) {
		return refuse()
	}
	info, err := os.Lstat(bin)
	if err != nil || !info.Mode().IsRegular() {
		return refuse()
	}
	recordPath := filepath.Join(owner, "RECORD")
	info, err = os.Lstat(recordPath)
	if err != nil || !info.Mode().IsRegular() {
		return refuse()
	}
	record, err := os.Open(recordPath)
	if err != nil {
		return refuse()
	}
	defer record.Close()
	rows := csv.NewReader(record)
	rows.FieldsPerRecord = 3
	var matched []string
	for {
		row, err := rows.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return refuse()
		}
		path := filepath.FromSlash(row[0])
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(owner), path)
		}
		path = filepath.Clean(path)
		if path != bin && path != target {
			continue
		}
		if matched != nil {
			return refuse()
		}
		matched = row
	}
	if matched == nil || !uvLauncherDigest(target, matched[1], matched[2]) {
		return refuse()
	}
	return target, nil
}

func uvLauncherDigest(path, digest, size string) bool {
	algorithm, encoded, _ := strings.Cut(digest, "=")
	var hash hash.Hash
	switch algorithm {
	case "sha256":
		hash = sha256.New()
	case "sha384":
		hash = sha512.New384()
	case "sha512":
		hash = sha512.New()
	default:
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	n, err := io.Copy(hash, file)
	if err != nil || base64.RawURLEncoding.EncodeToString(hash.Sum(nil)) != encoded {
		return false
	}
	if size == "" {
		return true
	}
	expected, err := strconv.ParseInt(size, 10, 64)
	return err == nil && expected == n
}
