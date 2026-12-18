package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/logoscore/logos-golang-factory-core/pkg/factory"
	"github.com/logoscore/logos-golang-protocol/protocol"
)

func packZIP(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries) ([]byte, bool, error) {
	password := stringValue(req.Values, "password")
	storeOnly := stringValue(req.Values, "compression") == "store"
	if password != "" {
		return packEncryptedZIP(ctx, job, req, prep, password, storeOnly)
	}

	method := zip.Deflate
	if storeOnly {
		method = zip.Store
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	now := time.Now().UTC()
	for _, e := range prep.entries {
		hdr := &zip.FileHeader{Name: e.relPath, Method: method, Modified: now}
		if e.execBit {
			hdr.SetMode(0o755)
		} else {
			hdr.SetMode(0o644)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, false, fmt.Errorf("zip create %q: %w", e.relPath, err)
		}
		if _, err := w.Write(e.data); err != nil {
			return nil, false, fmt.Errorf("zip write %q: %w", e.relPath, err)
		}
		job.Logf("packed %s (%d bytes)", e.relPath, len(e.data))
	}
	if err := zw.Close(); err != nil {
		return nil, false, fmt.Errorf("zip close: %w", err)
	}
	return buf.Bytes(), false, nil
}

func packEncryptedZIP(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries, password string, storeOnly bool) ([]byte, bool, error) {
	bin, ok := findTool("7zz", "7z")
	if !ok {
		return nil, false, factory.Fail("missing_tool", "7z is required to create password-protected ZIP archives")
	}
	workDir, err := os.MkdirTemp("", "crate-zip-*")
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	stageDir, err := writeStageDir(workDir, prep)
	if err != nil {
		return nil, false, err
	}
	outPath := filepath.Join(workDir, "out.zip")
	enc := "AES256"
	if stringValue(req.Values, "encryption") == "zipcrypto" {
		enc = "ZipCrypto"
	}
	level := "-mx=5"
	if storeOnly {
		level = "-mx=0"
	}
	job.Logf("packing password-protected ZIP (%s, %d entries)", enc, len(prep.entries))
	// Note: password is never logged.
	if out, err := runTool(ctx, stageDir, bin, "a", "-tzip", "-y", level, "-mem="+enc, "-p"+password, outPath, "."); err != nil {
		job.Logf("7z failed: %s", string(out))
		return nil, false, factory.Fail("pack_failed", "failed to create encrypted ZIP archive")
	}
	data, err := os.ReadFile(outPath)
	return data, true, err
}

func packTarGZ(job *factory.Job, req protocol.BuildRequest, prep preparedEntries) ([]byte, error) {
	level := gzip.DefaultCompression
	switch stringValue(req.Values, "compression_level") {
	case "fast":
		level = gzip.BestSpeed
	case "best":
		level = gzip.BestCompression
	}
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, level)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gw)
	now := time.Now().UTC()
	for _, e := range prep.entries {
		mode := int64(0o644)
		if e.execBit {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:    e.relPath,
			Mode:    mode,
			Size:    int64(len(e.data)),
			ModTime: now,
		}); err != nil {
			return nil, fmt.Errorf("tar header %q: %w", e.relPath, err)
		}
		if _, err := tw.Write(e.data); err != nil {
			return nil, fmt.Errorf("tar write %q: %w", e.relPath, err)
		}
		job.Logf("packed %s (%d bytes)", e.relPath, len(e.data))
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("tar close: %w", err)
	}
	if err := gw.Close(); err != nil {
		return nil, fmt.Errorf("gzip close: %w", err)
	}
	return buf.Bytes(), nil
}

func pack7z(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries) ([]byte, bool, error) {
	bin, ok := findTool("7zz", "7z")
	if !ok {
		return nil, false, factory.Fail("missing_tool", "7z is not installed in this crate instance")
	}
	workDir, err := os.MkdirTemp("", "crate-7z-*")
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	stageDir, err := writeStageDir(workDir, prep)
	if err != nil {
		return nil, false, err
	}
	outPath := filepath.Join(workDir, "out.7z")
	level := stringValue(req.Values, "compression_level")
	if level == "" {
		level = "5"
	}
	args := []string{"a", "-t7z", "-y", "-mx=" + level}
	password := stringValue(req.Values, "password")
	encrypted := password != ""
	if encrypted {
		args = append(args, "-p"+password)
		if boolValue(req.Values, "encrypt_headers", true) {
			args = append(args, "-mhe=on")
		}
	}
	args = append(args, outPath, ".")
	job.Logf("running 7z (level %s, encrypted=%v, %d entries)", level, encrypted, len(prep.entries))
	if out, err := runTool(ctx, stageDir, bin, args...); err != nil {
		job.Logf("7z failed: %s", string(out))
		return nil, false, factory.Fail("pack_failed", "7z failed; see build log")
	}
	data, err := os.ReadFile(outPath)
	return data, encrypted, err
}

func packRAR(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries) ([]byte, bool, error) {
	bin, ok := findTool("rar")
	if !ok {
		return nil, false, factory.Fail("missing_tool", "rar CLI is not installed in this crate instance")
	}
	workDir, err := os.MkdirTemp("", "crate-rar-*")
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	stageDir, err := writeStageDir(workDir, prep)
	if err != nil {
		return nil, false, err
	}
	outPath := filepath.Join(workDir, "out.rar")
	level := stringValue(req.Values, "compression_level")
	if level == "" {
		level = "3"
	}
	args := []string{"a", "-r", "-idq", "-m" + level}
	password := stringValue(req.Values, "password")
	encrypted := password != ""
	if encrypted {
		if boolValue(req.Values, "encrypt_headers", true) {
			args = append(args, "-hp"+password)
		} else {
			args = append(args, "-p"+password)
		}
	}
	args = append(args, outPath, ".")
	job.Logf("running rar (level %s, encrypted=%v, %d entries)", level, encrypted, len(prep.entries))
	if out, err := runTool(ctx, stageDir, bin, args...); err != nil {
		job.Logf("rar failed: %s", string(out))
		return nil, false, factory.Fail("pack_failed", "rar failed; see build log")
	}
	data, err := os.ReadFile(outPath)
	return data, encrypted, err
}
