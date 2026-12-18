package main

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/logoscore/logos-golang-factory-core/pkg/factory"
	"github.com/logoscore/logos-golang-protocol/protocol"
)

func packISO(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries) ([]byte, error) {
	bin, ok := findTool("xorriso", "genisoimage", "mkisofs")
	if !ok {
		return nil, factory.Fail("missing_tool", "xorriso or mkisofs is not installed in this crate instance")
	}
	workDir, err := os.MkdirTemp("", "crate-iso-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	stageDir, err := writeStageDir(workDir, prep)
	if err != nil {
		return nil, err
	}
	label := sanitizeVolumeLabel(stringValue(req.Values, "volume_label"), 32)
	outPath := filepath.Join(workDir, "out.iso")
	var args []string
	if filepath.Base(bin) == "xorriso" {
		args = []string{"-as", "mkisofs", "-J", "-R", "-V", label, "-o", outPath, stageDir}
	} else {
		args = []string{"-J", "-R", "-V", label, "-o", outPath, stageDir}
	}
	job.Logf("building ISO image (label %q, %d entries)", label, len(prep.entries))
	if out, err := runTool(ctx, workDir, bin, args...); err != nil {
		job.Logf("ISO creation failed: %s", string(out))
		return nil, factory.Fail("pack_failed", "ISO creation failed; see build log")
	}
	return os.ReadFile(outPath)
}

// packDiskImage creates a Windows-mountable VHD (format="vpc") or VHDX
// (format="vhdx") with an MBR partition table and a FAT32 filesystem populated
// completely in userspace via mkfs.vfat + mtools + qemu-img (no root or loop
// mount required).
func packDiskImage(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries, qemuFormat string) ([]byte, error) {
	mkfs, ok := findTool("mkfs.vfat", "/sbin/mkfs.vfat", "/usr/sbin/mkfs.vfat")
	if !ok {
		return nil, factory.Fail("missing_tool", "mkfs.vfat (dosfstools) is not installed in this crate instance")
	}
	mcopy, ok := findTool("mcopy")
	if !ok {
		return nil, factory.Fail("missing_tool", "mcopy (mtools) is not installed in this crate instance")
	}
	mmd, ok := findTool("mmd")
	if !ok {
		return nil, factory.Fail("missing_tool", "mmd (mtools) is not installed in this crate instance")
	}
	qemuImg, ok := findTool("qemu-img")
	if !ok {
		return nil, factory.Fail("missing_tool", "qemu-img (qemu-utils) is not installed in this crate instance")
	}

	workDir, err := os.MkdirTemp("", "crate-disk-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	stageDir, err := writeStageDir(workDir, prep)
	if err != nil {
		return nil, err
	}

	// Minimum FAT32 partition is ~36 MiB; add headroom above uncompressed payload size.
	const sectorSize int64 = 512
	const partStartSector uint32 = 2048 // 1 MiB alignment
	partMB := max(int64(40), (prep.uncompressed/(1<<20))+16)
	partBytes := partMB << 20
	partSectors := uint32(partBytes / sectorSize)

	partPath := filepath.Join(workDir, "part.fat")
	if err := os.Truncate(partPath, 0); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	pf, err := os.Create(partPath)
	if err != nil {
		return nil, err
	}
	if err := pf.Truncate(partBytes); err != nil {
		_ = pf.Close()
		return nil, err
	}
	if err := pf.Close(); err != nil {
		return nil, err
	}

	label := sanitizeVolumeLabel(stringValue(req.Values, "volume_label"), 11)
	job.Logf("formatting %d MiB FAT32 partition (label %q)", partMB, label)
	if out, err := runTool(ctx, workDir, mkfs, "-F", "32", "-n", label, partPath); err != nil {
		job.Logf("mkfs.vfat failed: %s", string(out))
		return nil, factory.Fail("pack_failed", "FAT32 formatting failed; see build log")
	}

	// Create any subdirectories inside the FAT32 image with mmd, then copy files with mcopy.
	dirs := collectParentDirs(prep.entryPaths)
	for _, d := range dirs {
		if out, err := runTool(ctx, workDir, mmd, "-i", partPath, "::/"+d); err != nil {
			job.Logf("mmd %s failed: %s", d, string(out))
			return nil, factory.Fail("pack_failed", "failed creating directory in disk image")
		}
	}
	for _, e := range prep.entries {
		src := filepath.Join(stageDir, filepath.FromSlash(e.relPath))
		if out, err := runTool(ctx, workDir, mcopy, "-i", partPath, src, "::/"+e.relPath); err != nil {
			job.Logf("mcopy %s failed: %s", e.relPath, string(out))
			return nil, factory.Fail("pack_failed", "failed copying file into disk image")
		}
		job.Logf("packed %s (%d bytes)", e.relPath, len(e.data))
	}

	// Assemble raw disk image: 1 MiB header (with MBR at sector 0) + FAT32 partition.
	rawPath := filepath.Join(workDir, "disk.raw")
	rawFile, err := os.Create(rawPath)
	if err != nil {
		return nil, err
	}
	mbr := buildMBR(partStartSector, partSectors)
	if _, err := rawFile.Write(mbr[:]); err != nil {
		_ = rawFile.Close()
		return nil, err
	}
	if _, err := rawFile.Seek(int64(partStartSector)*sectorSize, io.SeekStart); err != nil {
		_ = rawFile.Close()
		return nil, err
	}
	srcPart, err := os.Open(partPath)
	if err != nil {
		_ = rawFile.Close()
		return nil, err
	}
	if _, err := io.Copy(rawFile, srcPart); err != nil {
		_ = srcPart.Close()
		_ = rawFile.Close()
		return nil, err
	}
	_ = srcPart.Close()
	if err := rawFile.Close(); err != nil {
		return nil, err
	}

	outPath := filepath.Join(workDir, "out."+req.Target)
	args := []string{"convert", "-f", "raw", "-O", qemuFormat}
	if qemuFormat == "vpc" {
		sub := stringValue(req.Values, "subformat")
		if sub != "fixed" {
			sub = "dynamic"
		}
		args = append(args, "-o", "subformat="+sub)
	}
	args = append(args, rawPath, outPath)
	job.Logf("converting raw disk image to %s", req.Target)
	if out, err := runTool(ctx, workDir, qemuImg, args...); err != nil {
		job.Logf("qemu-img failed: %s", string(out))
		return nil, factory.Fail("pack_failed", "qemu-img conversion failed; see build log")
	}
	return os.ReadFile(outPath)
}

// buildMBR creates a 512-byte Master Boot Record with one primary FAT32 LBA
// partition (type 0x0C) starting at startLBA with length sectors.
func buildMBR(startLBA, sectors uint32) [512]byte {
	var mbr [512]byte
	// Partition entry 1 at offset 446.
	entry := mbr[446:462]
	entry[0] = 0x00 // non-bootable
	entry[1] = 0xFE // CHS start (LBA fallback)
	entry[2] = 0xFF
	entry[3] = 0xFF
	entry[4] = 0x0C // FAT32 LBA
	entry[5] = 0xFE // CHS end (LBA fallback)
	entry[6] = 0xFF
	entry[7] = 0xFF
	binary.LittleEndian.PutUint32(entry[8:12], startLBA)
	binary.LittleEndian.PutUint32(entry[12:16], sectors)
	mbr[510] = 0x55
	mbr[511] = 0xAA
	return mbr
}

func collectParentDirs(paths []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		dir := path.Dir(p)
		if dir == "." || dir == "/" || dir == "" {
			continue
		}
		parts := strings.Split(dir, "/")
		for i := range parts {
			cur := strings.Join(parts[:i+1], "/")
			if !seen[cur] {
				seen[cur] = true
				out = append(out, cur)
			}
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		da, db := strings.Count(a, "/"), strings.Count(b, "/")
		if da != db {
			return da - db
		}
		return strings.Compare(a, b)
	})
	return out
}

func sanitizeVolumeLabel(raw string, maxLen int) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
			if b.Len() >= maxLen {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "CRATE"
	}
	return b.String()
}
