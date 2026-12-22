package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/logoscore/logos-golang-factory-core/pkg/factory"
	"github.com/logoscore/logos-golang-protocol/protocol"
)

func packISO(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries) (string, error) {
	bin, ok := findTool("xorriso", "genisoimage", "mkisofs")
	if !ok {
		return "", factory.Fail("missing_tool", "xorriso or mkisofs is not installed in this crate instance")
	}
	label := sanitizeVolumeLabel(stringValue(req.Values, "volume_label"), 32)
	outPath := filepath.Join(prep.workDir, "out.iso")
	var args []string
	if filepath.Base(bin) == "xorriso" {
		args = []string{
			"-as", "mkisofs",
			"-iso-level", "3",
			"-J", "-joliet-long",
			"-sysid", "",
			"-appid", "",
			"-publisher", "",
			"-preparer", "",
			"-V", label,
			"-o", outPath,
			prep.stageDir,
		}
	} else {
		args = []string{
			"-iso-level", "3",
			"-J", "-joliet-long",
			"-sysid", "",
			"-A", "",
			"-publisher", "",
			"-p", "",
			"-V", label,
			"-o", outPath,
			prep.stageDir,
		}
	}
	job.Logf("building ISO image (label %q, %d entries)", label, len(prep.entries))
	if out, err := runTool(ctx, prep.workDir, bin, args...); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		job.Logf("ISO creation failed: %s", string(out))
		return "", factory.Fail("pack_failed", "ISO creation failed; see build log")
	}
	return outPath, nil
}

// packDiskImage creates a Windows-mountable VHD (format="vpc") or VHDX
// (format="vhdx") with an MBR partition table and a FAT32 filesystem populated
// completely in userspace via mkfs.vfat + mtools + qemu-img (no root or loop
// mount required).
func packDiskImage(ctx context.Context, job *factory.Job, req protocol.BuildRequest, prep preparedEntries, qemuFormat string) (string, error) {
	mkfs, ok := findTool("mkfs.vfat", "/sbin/mkfs.vfat", "/usr/sbin/mkfs.vfat")
	if !ok {
		return "", factory.Fail("missing_tool", "mkfs.vfat (dosfstools) is not installed in this crate instance")
	}
	mcopy, ok := findTool("mcopy")
	if !ok {
		return "", factory.Fail("missing_tool", "mcopy (mtools) is not installed in this crate instance")
	}
	mmd, ok := findTool("mmd")
	if !ok {
		return "", factory.Fail("missing_tool", "mmd (mtools) is not installed in this crate instance")
	}
	qemuImg, ok := findTool("qemu-img")
	if !ok {
		return "", factory.Fail("missing_tool", "qemu-img (qemu-utils) is not installed in this crate instance")
	}

	const maxFAT32FileSize int64 = (4 << 30) - 1
	for _, e := range prep.entries {
		if e.size > maxFAT32FileSize {
			return "", factory.Fail("fat32_file_too_large", fmt.Sprintf("%s exceeds FAT32 4 GiB per-file limit", e.relPath))
		}
	}

	// Minimum FAT32 partition is ~36 MiB; include proportional FAT + cluster slack.
	const sectorSize int64 = 512
	const partStartSector uint32 = 2048      // 1 MiB alignment
	const trailingSlackSectors uint32 = 2048 // 1 MiB trailing slack so VHD CHS rounding never truncates the MBR partition
	neededBytes := prep.uncompressed + prep.uncompressed/16 + int64(len(prep.entries))*32768 + (16 << 20)
	partMB := max(int64(40), (neededBytes+(1<<20)-1)>>20)
	partBytes := partMB << 20
	partSectors := uint32(partBytes / sectorSize)

	partPath := filepath.Join(prep.workDir, "part.fat")
	pf, err := os.Create(partPath)
	if err != nil {
		return "", err
	}
	if err := pf.Truncate(partBytes); err != nil {
		_ = pf.Close()
		return "", err
	}
	if err := pf.Close(); err != nil {
		return "", err
	}

	label := sanitizeVolumeLabel(stringValue(req.Values, "volume_label"), 11)
	var volID [4]byte
	_, _ = rand.Read(volID[:])
	job.Logf("formatting %d MiB FAT32 partition (label %q)", partMB, label)
	mkfsArgs := []string{"-F", "32", "-h", "2048", "-i", hex.EncodeToString(volID[:])}
	if label != "" {
		mkfsArgs = append(mkfsArgs, "-n", label)
	}
	mkfsArgs = append(mkfsArgs, partPath)
	if out, err := runTool(ctx, prep.workDir, mkfs, mkfsArgs...); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		job.Logf("mkfs.vfat failed: %s", string(out))
		return "", factory.Fail("pack_failed", "FAT32 formatting failed; see build log")
	}
	if err := scrubFAT32BootSectors(partPath); err != nil {
		return "", fmt.Errorf("scrub FAT32 boot sectors: %w", err)
	}

	// Create any subdirectories inside the FAT32 image with mmd, then copy files with mcopy.
	dirs := collectParentDirs(prep.entryPaths)
	for _, d := range dirs {
		if out, err := runTool(ctx, prep.workDir, mmd, "-i", partPath, "::/"+d); err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			job.Logf("mmd %s failed: %s", d, string(out))
			return "", factory.Fail("pack_failed", "failed creating directory in disk image")
		}
	}
	for _, e := range prep.entries {
		if out, err := runTool(ctx, prep.workDir, mcopy, "-i", partPath, e.srcPath, "::/"+e.relPath); err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			job.Logf("mcopy %s failed: %s", e.relPath, string(out))
			return "", factory.Fail("pack_failed", "failed copying file into disk image")
		}
		job.Logf("packed %s (%d bytes)", e.relPath, e.size)
	}
	// Reclaim stage directory space before assembling disk.raw.
	_ = os.RemoveAll(prep.stageDir)

	// Assemble raw disk image: 1 MiB header (with MBR at sector 0) + FAT32 partition + 1 MiB trailing slack.
	rawPath := filepath.Join(prep.workDir, "disk.raw")
	rawFile, err := os.Create(rawPath)
	if err != nil {
		return "", err
	}
	mbr := buildMBR(partStartSector, partSectors)
	if _, err := rawFile.Write(mbr[:]); err != nil {
		_ = rawFile.Close()
		return "", err
	}
	if _, err := rawFile.Seek(int64(partStartSector)*sectorSize, io.SeekStart); err != nil {
		_ = rawFile.Close()
		return "", err
	}
	srcPart, err := os.Open(partPath)
	if err != nil {
		_ = rawFile.Close()
		return "", err
	}
	if _, err := io.Copy(rawFile, srcPart); err != nil {
		_ = srcPart.Close()
		_ = rawFile.Close()
		return "", err
	}
	_ = srcPart.Close()
	_ = os.Remove(partPath)

	totalDiskBytes := int64(partStartSector+partSectors+trailingSlackSectors) * sectorSize
	if err := rawFile.Truncate(totalDiskBytes); err != nil {
		_ = rawFile.Close()
		return "", err
	}
	if err := rawFile.Close(); err != nil {
		return "", err
	}

	outPath := filepath.Join(prep.workDir, "out."+req.Target)
	args := []string{"convert", "-f", "raw", "-O", qemuFormat}
	if qemuFormat == "vpc" {
		sub := stringValue(req.Values, "subformat")
		if sub != "fixed" {
			sub = "dynamic"
		}
		// force_size=on writes "qem2" creator signature so Windows honors exact
		// Current Size instead of legacy CHS geometry rounding.
		args = append(args, "-o", "subformat="+sub+",force_size=on")
	}
	args = append(args, rawPath, outPath)
	job.Logf("converting raw disk image to %s", req.Target)
	if out, err := runTool(ctx, prep.workDir, qemuImg, args...); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		job.Logf("qemu-img failed: %s", string(out))
		return "", factory.Fail("pack_failed", "qemu-img conversion failed; see build log")
	}
	_ = os.Remove(rawPath)
	switch qemuFormat {
	case "vpc":
		if err := scrubVHDFooters(outPath); err != nil {
			return "", fmt.Errorf("scrub VHD footer: %w", err)
		}
	case "vhdx":
		if err := scrubVHDXCreator(outPath); err != nil {
			return "", fmt.Errorf("scrub VHDX creator: %w", err)
		}
	}
	return outPath, nil
}

// scrubFAT32BootSectors replaces mkfs.vfat's OEM name ("mkfs.fat") with
// Windows' standard "MSDOS5.0" and zeros the dosfstools English boot error
// message in both the primary and backup FAT32 boot sectors.
func scrubFAT32BootSectors(partPath string) error {
	f, err := os.OpenFile(partPath, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	var vbr [512]byte
	if _, err := io.ReadFull(f, vbr[:]); err != nil {
		return err
	}
	if vbr[510] != 0x55 || vbr[511] != 0xAA || string(vbr[82:90]) != "FAT32   " {
		return fmt.Errorf("unexpected FAT32 boot sector")
	}
	backupSec := binary.LittleEndian.Uint16(vbr[50:52])
	copy(vbr[3:11], "MSDOS5.0")
	clear(vbr[0x5A:0x1FE])

	if _, err := f.WriteAt(vbr[:], 0); err != nil {
		return err
	}
	if backupSec > 0 && backupSec < 32 {
		if _, err := f.WriteAt(vbr[:], int64(backupSec)*512); err != nil {
			return err
		}
	}
	return f.Close()
}

// scrubVHDFooters replaces qemu-img's "qem2" Creator Application / Version in
// the 512-byte conectix footer (and dynamic VHD header copy at offset 0) with
// Windows DiskPart/Hyper-V values ("win " + 0x000a0000) and recomputes the
// 1's-complement checksum.
func scrubVHDFooters(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() < 512 {
		return fmt.Errorf("VHD too small (%d bytes)", info.Size())
	}

	offsets := []int64{info.Size() - 512}
	var head [8]byte
	if _, err := f.ReadAt(head[:], 0); err == nil && string(head[:]) == "conectix" && info.Size() > 512 {
		offsets = append([]int64{0}, offsets...)
	}

	for _, off := range offsets {
		var footer [512]byte
		if _, err := f.ReadAt(footer[:], off); err != nil {
			return err
		}
		if string(footer[0:8]) != "conectix" {
			return fmt.Errorf("missing conectix footer at offset %d", off)
		}
		copy(footer[28:32], "win ")
		binary.BigEndian.PutUint32(footer[32:36], 0x000a0000)
		copy(footer[36:40], "Wi2k")
		clear(footer[64:68])
		var sum uint32
		for _, b := range footer {
			sum += uint32(b)
		}
		binary.BigEndian.PutUint32(footer[64:68], ^sum)
		if _, err := f.WriteAt(footer[:], off); err != nil {
			return err
		}
	}
	return f.Close()
}

// scrubVHDXCreator replaces qemu-img's UTF-16LE Creator string in the
// VHDX_FILE_IDENTIFIER header (bytes 8..520, not covered by any CRC) with a
// standard Windows creator string.
func scrubVHDXCreator(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	var hdr [520]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		return err
	}
	if string(hdr[0:8]) != "vhdxfile" {
		return fmt.Errorf("missing vhdxfile signature")
	}
	clear(hdr[8:520])
	encoded := utf16.Encode([]rune("Microsoft Windows 10.0.19041"))
	for i, r := range encoded {
		if 8+i*2+2 > len(hdr) {
			break
		}
		binary.LittleEndian.PutUint16(hdr[8+i*2:8+i*2+2], r)
	}
	if _, err := f.WriteAt(hdr[8:520], 8); err != nil {
		return err
	}
	return f.Close()
}

// buildMBR creates a 512-byte Master Boot Record with a non-zero 32-bit NT
// Disk Signature and one primary FAT32 LBA partition (type 0x0C) starting at
// startLBA with length sectors.
func buildMBR(startLBA, sectors uint32) [512]byte {
	var mbr [512]byte
	// Non-zero 32-bit Windows NT Disk Signature at offset 440 prevents disk
	// signature collisions when multiple VHDs are mounted on the same host.
	_, _ = rand.Read(mbr[440:444])
	if mbr[440]|mbr[441]|mbr[442]|mbr[443] == 0 {
		mbr[440] = 0x4C
	}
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
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == ' ' {
			b.WriteRune(r)
			if b.Len() >= maxLen {
				break
			}
		}
	}
	return strings.TrimSpace(b.String())
}
