package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/logoscore/logos-golang-factory-core/pkg/factory"
	"github.com/logoscore/logos-golang-protocol/protocol"
)

func packZIP(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries) (string, bool, error) {
	password := rawStringValue(req.Values, "password")
	storeOnly := stringValue(req.Values, "compression") == "store"
	if password != "" {
		return packEncryptedZIP(ctx, job, req, prep, password, storeOnly)
	}

	method := zip.Deflate
	if storeOnly {
		method = zip.Store
	}
	outPath := filepath.Join(prep.workDir, "out.zip")
	outFile, err := os.Create(outPath)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = outFile.Close() }()

	zw := zip.NewWriter(outFile)
	now := time.Now().UTC()
	for _, e := range prep.entries {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
		hdr := &zip.FileHeader{Name: e.relPath, Method: method, Modified: now}
		if e.execBit {
			hdr.SetMode(0o755)
		} else {
			hdr.SetMode(0o644)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return "", false, fmt.Errorf("zip create %q: %w", e.relPath, err)
		}
		if err := copyFileToWriter(e.srcPath, w); err != nil {
			return "", false, fmt.Errorf("zip write %q: %w", e.relPath, err)
		}
		job.Logf("packed %s (%d bytes)", e.relPath, e.size)
	}
	if err := zw.Close(); err != nil {
		return "", false, fmt.Errorf("zip close: %w", err)
	}
	if err := outFile.Close(); err != nil {
		return "", false, err
	}
	return outPath, false, nil
}

func packEncryptedZIP(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries, password string, storeOnly bool) (string, bool, error) {
	bin, ok := findTool("7zz", "7z")
	if !ok {
		return "", false, factory.Fail("missing_tool", "7z is required to create password-protected ZIP archives")
	}
	outPath := filepath.Join(prep.workDir, "out.zip")
	enc := "AES256"
	if stringValue(req.Values, "encryption") == "zipcrypto" {
		enc = "ZipCrypto"
	}
	level := "-mx=5"
	if storeOnly {
		level = "-mx=0"
	}
	job.Logf("packing password-protected ZIP (%s, %d entries)", enc, len(prep.entries))
	if out, err := runTool(ctx, prep.stageDir, bin, "a", "-tzip", "-y", level, "-mem="+enc, "-p"+password, outPath, "."); err != nil {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		job.Logf("7z failed: %s", redactSecret(out, password))
		return "", false, factory.Fail("pack_failed", "failed to create encrypted ZIP archive")
	}
	return outPath, true, nil
}

func packTarGZ(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries) (string, error) {
	level := gzip.DefaultCompression
	switch stringValue(req.Values, "compression_level") {
	case "fast":
		level = gzip.BestSpeed
	case "best":
		level = gzip.BestCompression
	}
	outPath := filepath.Join(prep.workDir, "out.tar.gz")
	outFile, err := os.Create(outPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = outFile.Close() }()

	gw, err := gzip.NewWriterLevel(outFile, level)
	if err != nil {
		return "", err
	}
	tw := tar.NewWriter(gw)
	now := time.Now().UTC()
	for _, e := range prep.entries {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		mode := int64(0o644)
		if e.execBit {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:    e.relPath,
			Mode:    mode,
			Size:    e.size,
			ModTime: now,
		}); err != nil {
			return "", fmt.Errorf("tar header %q: %w", e.relPath, err)
		}
		if err := copyFileToWriter(e.srcPath, tw); err != nil {
			return "", fmt.Errorf("tar write %q: %w", e.relPath, err)
		}
		job.Logf("packed %s (%d bytes)", e.relPath, e.size)
	}
	if err := tw.Close(); err != nil {
		return "", fmt.Errorf("tar close: %w", err)
	}
	if err := gw.Close(); err != nil {
		return "", fmt.Errorf("gzip close: %w", err)
	}
	if err := outFile.Close(); err != nil {
		return "", err
	}
	return outPath, nil
}

func pack7z(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries) (string, bool, error) {
	bin, ok := findTool("7zz", "7z")
	if !ok {
		return "", false, factory.Fail("missing_tool", "7z is not installed in this crate instance")
	}
	outPath := filepath.Join(prep.workDir, "out.7z")
	level := stringValue(req.Values, "compression_level")
	if level == "" {
		level = "5"
	}
	args := []string{"a", "-t7z", "-y", "-mx=" + level}
	password := rawStringValue(req.Values, "password")
	encrypted := password != ""
	if encrypted {
		args = append(args, "-p"+password)
		if boolValue(req.Values, "encrypt_headers", true) {
			args = append(args, "-mhe=on")
		}
	}
	args = append(args, outPath, ".")
	job.Logf("running 7z (level %s, encrypted=%v, %d entries)", level, encrypted, len(prep.entries))
	if out, err := runTool(ctx, prep.stageDir, bin, args...); err != nil {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		job.Logf("7z failed: %s", redactSecret(out, password))
		return "", false, factory.Fail("pack_failed", "7z failed; see build log")
	}
	return outPath, encrypted, nil
}

func packRAR(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries) (string, bool, error) {
	bin, ok := findTool("rar")
	if !ok {
		return "", false, factory.Fail("missing_tool", "rar CLI is not installed in this crate instance")
	}
	outPath := filepath.Join(prep.workDir, "out.rar")
	level := stringValue(req.Values, "compression_level")
	if level == "" {
		level = "3"
	}
	args := []string{"a", "-r", "-idq", "-m" + level}
	password := rawStringValue(req.Values, "password")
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
	if out, err := runTool(ctx, prep.stageDir, bin, args...); err != nil {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		job.Logf("rar failed: %s", redactSecret(out, password))
		return "", false, factory.Fail("pack_failed", "rar failed; see build log")
	}
	return outPath, encrypted, nil
}

func copyFileToWriter(srcPath string, dst io.Writer) error {
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = io.Copy(dst, f)
	return err
}
