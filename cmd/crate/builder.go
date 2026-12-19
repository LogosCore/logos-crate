package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/logoscore/logos-golang-factory-core/pkg/factory"
	"github.com/logoscore/logos-golang-protocol/protocol"
)

var (
	stepFetch  = protocol.BuildStep{ID: "fetch", Label: "Fetch inputs"}
	stepPack   = protocol.BuildStep{ID: "pack", Label: "Build container"}
	stepUpload = protocol.BuildStep{ID: "upload", Label: "Upload artifact"}
)

type crateBuilder struct{}

func (b *crateBuilder) Steps(_ protocol.BuildRequest) []protocol.BuildStep {
	return []protocol.BuildStep{stepFetch, stepPack, stepUpload}
}

func (b *crateBuilder) Build(ctx context.Context, job *factory.Job) (factory.Result, error) {
	if job.Request.Target == targetHTMLSmuggle {
		return b.buildHTMLSmuggle(ctx, job)
	}
	return b.buildContainer(ctx, job)
}

type stagedEntry struct {
	relPath string
	srcPath string
	size    int64
	execBit bool
}

type crateManifest struct {
	BuildID   string               `json:"build_id"`
	Target    string               `json:"target"`
	CreatedAt string               `json:"created_at"`
	Items     []crateManifestEntry `json:"items"`
}

type crateManifestEntry struct {
	Entry    string   `json:"entry"`
	Source   string   `json:"source"`
	BuildID  string   `json:"build_id,omitempty"`
	FileID   string   `json:"file_id,omitempty"`
	Factory  string   `json:"factory,omitempty"`
	Target   string   `json:"target,omitempty"`
	Filename string   `json:"filename"`
	Size     int64    `json:"size"`
	SHA256   string   `json:"sha256"`
	Format   string   `json:"format,omitempty"`
	Platform string   `json:"platform"`
	Traits   []string `json:"traits,omitempty"`
}

type preparedEntries struct {
	workDir      string
	stageDir     string
	entries      []stagedEntry
	entryPaths   []string
	uncompressed int64
	nested       bool
}

func (b *crateBuilder) buildContainer(ctx context.Context, job *factory.Job) (factory.Result, error) {
	req := job.Request
	inputs := job.Inputs("items")
	if len(inputs) == 0 {
		return factory.Result{}, factory.Fail("no_inputs", "at least one build artifact or file is required")
	}

	workDir, err := os.MkdirTemp("", "crate-build-*")
	if err != nil {
		return factory.Result{}, err
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	stageDir := filepath.Join(workDir, "stage")
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return factory.Result{}, err
	}

	job.Step(stepFetch.ID, fmt.Sprintf("fetching %d input(s)", len(inputs)))
	prep, err := stageInputsToDisk(ctx, job, req, inputs, workDir, stageDir)
	if err != nil {
		return factory.Result{}, err
	}

	job.Step(stepPack.ID, "packing "+req.Target)
	var (
		outPath     string
		ext         string
		mediaType   string
		encrypted   bool
		encryptable bool
	)
	switch req.Target {
	case targetZIP:
		outPath, encrypted, err = packZIP(ctx, job, req, prep)
		ext, mediaType, encryptable = ".zip", "application/zip", true
	case targetTarGZ:
		outPath, err = packTarGZ(ctx, job, req, prep)
		ext, mediaType = ".tar.gz", "application/gzip"
	case target7z:
		outPath, encrypted, err = pack7z(ctx, job, req, prep)
		ext, mediaType, encryptable = ".7z", "application/x-7z-compressed", true
	case targetRAR:
		outPath, encrypted, err = packRAR(ctx, job, req, prep)
		ext, mediaType, encryptable = ".rar", "application/vnd.rar", true
	case targetISO:
		outPath, err = packISO(ctx, job, req, prep)
		ext, mediaType = ".iso", "application/x-iso9660-image"
	case targetVHD:
		outPath, err = packDiskImage(ctx, job, req, prep, "vpc")
		ext, mediaType = ".vhd", "application/x-vhd"
	case targetVHDX:
		outPath, err = packDiskImage(ctx, job, req, prep, "vhdx")
		ext, mediaType = ".vhdx", "application/x-vhdx"
	default:
		return factory.Result{}, factory.Fail("unknown_target", "unsupported target "+req.Target)
	}
	if err != nil {
		return factory.Result{}, err
	}

	outFile, err := os.Open(outPath)
	if err != nil {
		return factory.Result{}, err
	}
	defer func() { _ = outFile.Close() }()
	info, err := outFile.Stat()
	if err != nil {
		return factory.Result{}, err
	}

	stem := outputStem(req, ext)
	filename := stem + ext
	job.Step(stepUpload.ID, "uploading "+filename)
	job.Logf("uploading %s: %d bytes (%d uncompressed), %s", filename, info.Size(), prep.uncompressed, mediaType)
	if err := job.UploadArtifact(ctx, filename, mediaType, outFile); err != nil {
		job.Logf("upload failed: %v", err)
		return factory.Result{}, err
	}
	job.Logf("uploaded %s", filename)

	var traits []string
	if encrypted {
		traits = append(traits, "encrypted")
	}
	if prep.nested {
		traits = append(traits, "nested")
	}
	meta := map[string]any{
		"file_count":        len(prep.entryPaths),
		"uncompressed_size": prep.uncompressed,
		"entries":           strings.Join(prep.entryPaths, "\n"),
	}
	if encryptable {
		meta["encrypted"] = encrypted
	}
	return factory.Result{Traits: traits, Metadata: meta}, nil
}

func defaultIncludeManifest(target string) bool {
	switch target {
	case targetZIP, targetTarGZ, target7z, targetRAR:
		return true
	default:
		return false
	}
}

func stageInputsToDisk(
	ctx context.Context,
	job *factory.Job,
	req protocol.BuildRequest,
	inputs []protocol.BuildInputArtifact,
	workDir, stageDir string,
) (preparedEntries, error) {
	folder := sanitizeFolder(stringValue(req.Values, "folder"))
	includeManifest := boolValue(req.Values, "include_manifest", defaultIncludeManifest(req.Target))
	used := map[string]bool{}
	now := time.Now().UTC()

	var (
		entries      []stagedEntry
		entryPaths   []string
		manifestList []crateManifestEntry
		uncompressed int64
		nested       bool
	)
	for i, in := range inputs {
		if in.IsFile() {
			job.Logf("fetching input %d/%d: file %s (%s, %d bytes)", i+1, len(inputs), in.Filename, in.Platform, in.Size)
		} else {
			job.Logf("fetching input %d/%d: %s (%s, %s, %d bytes) from %s/%s",
				i+1, len(inputs), in.Filename, in.Format, in.Platform, in.Size, in.Factory, in.Target)
		}
		base := sanitizeFilename(in.Filename)
		if base == "" {
			base = "item-" + shortID(in.ID())
		}
		rel := uniqueEntry(folder, base, in.ID(), used)
		dst := filepath.Join(stageDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return preparedEntries{}, err
		}
		if err := job.DownloadInput(ctx, in, dst); err != nil {
			if ctx.Err() != nil {
				return preparedEntries{}, ctx.Err()
			}
			job.Logf("failed to download input %s: %v", in.ID(), err)
			return preparedEntries{}, factory.Fail("input_unreadable", err.Error())
		}
		execBit := isExecutableArtifact(in, base)
		mode := os.FileMode(0o644)
		if execBit {
			mode = 0o755
		}
		if err := os.Chmod(dst, mode); err != nil {
			return preparedEntries{}, err
		}
		if isNestedContainer(in) {
			nested = true
		}
		entries = append(entries, stagedEntry{relPath: rel, srcPath: dst, size: in.Size, execBit: execBit})
		entryPaths = append(entryPaths, rel)
		uncompressed += in.Size
		manifestList = append(manifestList, crateManifestEntry{
			Entry:    rel,
			Source:   in.EffectiveSource(),
			BuildID:  in.BuildID,
			FileID:   in.FileID,
			Factory:  in.Factory,
			Target:   in.Target,
			Filename: in.Filename,
			Size:     in.Size,
			SHA256:   in.SHA256,
			Format:   in.Format,
			Platform: in.Platform,
			Traits:   in.Traits,
		})
	}

	if includeManifest {
		mb, err := json.MarshalIndent(crateManifest{
			BuildID:   req.BuildID,
			Target:    req.Target,
			CreatedAt: now.Format(time.RFC3339),
			Items:     manifestList,
		}, "", "  ")
		if err != nil {
			return preparedEntries{}, fmt.Errorf("marshal manifest: %w", err)
		}
		mb = append(mb, '\n')
		rel := uniqueEntry(folder, "manifest.json", req.BuildID, used)
		dst := filepath.Join(stageDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return preparedEntries{}, err
		}
		if err := os.WriteFile(dst, mb, 0o644); err != nil {
			return preparedEntries{}, err
		}
		entries = append(entries, stagedEntry{relPath: rel, srcPath: dst, size: int64(len(mb))})
		entryPaths = append(entryPaths, rel)
		uncompressed += int64(len(mb))
	}

	return preparedEntries{
		workDir:      workDir,
		stageDir:     stageDir,
		entries:      entries,
		entryPaths:   entryPaths,
		uncompressed: uncompressed,
		nested:       nested,
	}, nil
}

func isExecutableArtifact(in protocol.BuildInputArtifact, base string) bool {
	switch in.Format {
	case protocol.FormatELF, protocol.FormatMachO, protocol.FormatSO, protocol.FormatDylib, protocol.FormatSH:
		return true
	}
	return strings.HasSuffix(strings.ToLower(base), ".sh")
}

func isNestedContainer(in protocol.BuildInputArtifact) bool {
	if slices.Contains(in.Traits, "archive") || slices.Contains(in.Traits, "disk-image") {
		return true
	}
	switch in.Format {
	case protocol.FormatZip, protocol.FormatTarGZ, protocol.Format7z, "seven-zip",
		protocol.FormatRAR, protocol.FormatISO, protocol.FormatVHD, protocol.FormatVHDX, protocol.FormatDMG:
		return true
	}
	low := strings.ToLower(in.Filename)
	for _, suf := range []string{".zip", ".tar.gz", ".tgz", ".tar", ".7z", ".rar", ".iso", ".vhd", ".vhdx", ".dmg"} {
		if strings.HasSuffix(low, suf) {
			return true
		}
	}
	return false
}

const maxToolOutputBytes = 64 << 10

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = l.buf.Write(p)
		} else {
			_, _ = l.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func runTool(ctx context.Context, dir, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = append(os.Environ(), "LC_CTYPE=C.UTF-8", "MTOOLS_SKIP_CHECK=1")
	out := &limitedBuffer{max: maxToolOutputBytes}
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	return out.buf.Bytes(), err
}

func redactSecret(output []byte, secret string) string {
	s := string(output)
	if secret != "" {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	return s
}

func findTool(names ...string) (string, bool) {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p, true
		}
	}
	return "", false
}

func outputStem(req protocol.BuildRequest, ext string) string {
	raw := stringValue(req.Values, "archive_name")
	if len(raw) > len(ext) && strings.EqualFold(raw[len(raw)-len(ext):], ext) {
		raw = raw[:len(raw)-len(ext)]
	}
	stem := sanitizeFilename(raw)
	stem = truncateUTF8Bytes(stem, 200)
	if stem == "" {
		stem = "crate-" + shortID(req.BuildID)
	}
	return stem
}

func stringValue(values map[string]any, key string) string {
	s, _ := values[key].(string)
	return strings.TrimSpace(s)
}

// rawStringValue preserves leading and trailing whitespace (essential for passwords).
func rawStringValue(values map[string]any, key string) string {
	s, _ := values[key].(string)
	return s
}

func boolValue(values map[string]any, key string, def bool) bool {
	if v, ok := values[key].(bool); ok {
		return v
	}
	return def
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	if id == "" {
		return "item"
	}
	return id
}

var windowsReservedNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// cleanSegment strips control chars, replaces FAT32/Windows illegal characters,
// trims trailing spaces/dots (unless it's a leading-dot name), and avoids
// Windows reserved device stems.
func cleanSegment(seg string) string {
	var b strings.Builder
	for _, r := range seg {
		if unicode.IsControl(r) {
			continue
		}
		switch r {
		case ':', '*', '?', '"', '<', '>', '|':
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	s := strings.TrimSpace(b.String())
	s = strings.TrimRight(s, ". ")
	if s == "" || s == "." || s == ".." {
		return ""
	}
	stem := s
	if dot := strings.IndexByte(s, '.'); dot > 0 {
		stem = s[:dot]
	}
	if windowsReservedNames[strings.ToUpper(stem)] {
		s = "_" + s
	}
	return truncateUTF8Bytes(s, 230)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for len(s) > maxBytes {
		_, size := utf8.DecodeLastRuneInString(s)
		if size <= 0 {
			return s[:maxBytes]
		}
		s = s[:len(s)-size]
	}
	return s
}

func sanitizeFolder(raw string) string {
	raw = strings.ReplaceAll(raw, "\\", "/")
	var parts []string
	for _, seg := range strings.Split(raw, "/") {
		seg = cleanSegment(seg)
		if seg == "" {
			continue
		}
		parts = append(parts, seg)
	}
	return strings.Join(parts, "/")
}

func sanitizeFilename(raw string) string {
	raw = strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	base := path.Base(raw)
	if base == "" || base == "." || base == "/" || base == ".." {
		return ""
	}
	return cleanSegment(base)
}

func splitStemAndExt(base string) (string, string) {
	low := strings.ToLower(base)
	for _, dbl := range []string{".tar.gz", ".tar.bz2", ".tar.xz"} {
		if len(base) > len(dbl) && strings.HasSuffix(low, dbl) {
			return base[:len(base)-len(dbl)], base[len(base)-len(dbl):]
		}
	}
	// Leading-dot single-dot dotfiles like ".bashrc" have stem=".bashrc", ext="".
	if strings.HasPrefix(base, ".") && strings.Count(base, ".") == 1 {
		return base, ""
	}
	ext := path.Ext(base)
	if ext == base {
		return base, ""
	}
	return strings.TrimSuffix(base, ext), ext
}

// uniqueEntry deduplicates relative paths case-insensitively so entries never
// collide on FAT32 (VHD/VHDX), Joliet (ISO), or Windows/macOS archive extractors.
func uniqueEntry(folder, base, id string, used map[string]bool) string {
	join := func(name string) string {
		if folder == "" {
			return name
		}
		return folder + "/" + name
	}
	candidate := join(base)
	key := strings.ToLower(candidate)
	if !used[key] {
		used[key] = true
		return candidate
	}
	stem, ext := splitStemAndExt(base)
	maxStem := max(16, 240-len(ext)-16)
	stem = truncateUTF8Bytes(stem, maxStem)
	sid := shortID(id)
	candidate = join(fmt.Sprintf("%s-%s%s", stem, sid, ext))
	key = strings.ToLower(candidate)
	for n := 2; used[key]; n++ {
		candidate = join(fmt.Sprintf("%s-%s-%d%s", stem, sid, n, ext))
		key = strings.ToLower(candidate)
	}
	used[key] = true
	return candidate
}
