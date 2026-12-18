package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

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

type fetchedItem struct {
	art  protocol.BuildInputArtifact
	data []byte
}

type stagedEntry struct {
	relPath string
	data    []byte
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

	job.Step(stepFetch.ID, fmt.Sprintf("fetching %d input(s)", len(inputs)))
	fetched := make([]fetchedItem, 0, len(inputs))
	nested := false
	for i, in := range inputs {
		if in.IsFile() {
			job.Logf("fetching input %d/%d: file %s (%s, %d bytes)", i+1, len(inputs), in.Filename, in.Platform, in.Size)
		} else {
			job.Logf("fetching input %d/%d: %s (%s, %s, %d bytes) from %s/%s",
				i+1, len(inputs), in.Filename, in.Format, in.Platform, in.Size, in.Factory, in.Target)
		}
		data, err := job.ReadInput(ctx, in)
		if err != nil {
			job.Logf("failed to read input %s: %v", in.ID(), err)
			return factory.Result{}, factory.Fail("input_unreadable", err.Error())
		}
		if isNestedContainer(in) {
			nested = true
		}
		fetched = append(fetched, fetchedItem{art: in, data: data})
	}

	prep, err := prepareEntries(req, fetched, nested)
	if err != nil {
		return factory.Result{}, err
	}

	job.Step(stepPack.ID, "packing "+req.Target)
	var (
		outBytes  []byte
		ext       string
		mediaType string
		encrypted bool
	)
	switch req.Target {
	case targetZIP:
		outBytes, encrypted, err = packZIP(ctx, job, req, prep)
		ext, mediaType = ".zip", "application/zip"
	case targetTarGZ:
		outBytes, err = packTarGZ(job, req, prep)
		ext, mediaType = ".tar.gz", "application/gzip"
	case target7z:
		outBytes, encrypted, err = pack7z(ctx, job, req, prep)
		ext, mediaType = ".7z", "application/x-7z-compressed"
	case targetRAR:
		outBytes, encrypted, err = packRAR(ctx, job, req, prep)
		ext, mediaType = ".rar", "application/vnd.rar"
	case targetISO:
		outBytes, err = packISO(ctx, job, req, prep)
		ext, mediaType = ".iso", "application/x-iso9660-image"
	case targetVHD:
		outBytes, err = packDiskImage(ctx, job, req, prep, "vpc")
		ext, mediaType = ".vhd", "application/x-vhd"
	case targetVHDX:
		outBytes, err = packDiskImage(ctx, job, req, prep, "vhdx")
		ext, mediaType = ".vhdx", "application/x-vhdx"
	default:
		return factory.Result{}, factory.Fail("unknown_target", "unsupported target "+req.Target)
	}
	if err != nil {
		return factory.Result{}, err
	}

	stem := outputStem(req, ext)
	filename := stem + ext
	sum := sha256.Sum256(outBytes)
	job.Step(stepUpload.ID, "uploading "+filename)
	job.Logf("uploading %s: %d bytes (%d uncompressed), %s, SHA-256 %x", filename, len(outBytes), prep.uncompressed, mediaType, sum)
	if err := job.UploadArtifact(ctx, filename, mediaType, bytes.NewReader(outBytes)); err != nil {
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
	if encrypted {
		meta["encrypted"] = true
	}
	return factory.Result{Traits: traits, Metadata: meta}, nil
}

func prepareEntries(req protocol.BuildRequest, fetched []fetchedItem, nested bool) (preparedEntries, error) {
	folder := sanitizeFolder(stringValue(req.Values, "folder"))
	includeManifest := boolValue(req.Values, "include_manifest", false)
	used := map[string]bool{}
	now := time.Now().UTC()

	var (
		entries      []stagedEntry
		entryPaths   []string
		manifestList []crateManifestEntry
		uncompressed int64
	)
	for _, item := range fetched {
		rawName := item.art.Filename
		if item.art.IsFile() {
			if override := stringValue(item.art.Metadata, "entry_name"); override != "" {
				rawName = override
			}
		}
		base := sanitizeFilename(rawName)
		if base == "" {
			base = "item-" + shortID(item.art.ID())
		}
		rel := uniqueEntry(folder, base, item.art.ID(), used)
		execBit := item.art.Format == protocol.FormatELF || strings.HasSuffix(strings.ToLower(base), ".sh")
		entries = append(entries, stagedEntry{relPath: rel, data: item.data, execBit: execBit})
		entryPaths = append(entryPaths, rel)
		uncompressed += int64(len(item.data))
		manifestList = append(manifestList, crateManifestEntry{
			Entry:    rel,
			Source:   item.art.EffectiveSource(),
			BuildID:  item.art.BuildID,
			FileID:   item.art.FileID,
			Factory:  item.art.Factory,
			Target:   item.art.Target,
			Filename: item.art.Filename,
			Size:     item.art.Size,
			SHA256:   item.art.SHA256,
			Format:   item.art.Format,
			Platform: item.art.Platform,
			Traits:   item.art.Traits,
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
		entries = append(entries, stagedEntry{relPath: rel, data: mb})
		entryPaths = append(entryPaths, rel)
		uncompressed += int64(len(mb))
	}
	return preparedEntries{
		entries:      entries,
		entryPaths:   entryPaths,
		uncompressed: uncompressed,
		nested:       nested,
	}, nil
}

// writeStageDir writes prep.entries into a fresh directory under workDir/stage.
func writeStageDir(workDir string, prep preparedEntries) (string, error) {
	stageDir := filepath.Join(workDir, "stage")
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return "", err
	}
	for _, e := range prep.entries {
		dst := filepath.Join(stageDir, filepath.FromSlash(e.relPath))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return "", err
		}
		mode := os.FileMode(0o644)
		if e.execBit {
			mode = 0o755
		}
		if err := os.WriteFile(dst, e.data, mode); err != nil {
			return "", err
		}
	}
	return stageDir, nil
}

func isNestedContainer(in protocol.BuildInputArtifact) bool {
	if slices.Contains(in.Traits, "archive") || slices.Contains(in.Traits, "disk-image") {
		return true
	}
	switch in.Format {
	case protocol.FormatZip, "tar-gz", "seven-zip", "rar", "iso", "vhd", "vhdx":
		return true
	}
	low := strings.ToLower(in.Filename)
	for _, suf := range []string{".zip", ".tar.gz", ".tgz", ".7z", ".rar", ".iso", ".vhd", ".vhdx"} {
		if strings.HasSuffix(low, suf) {
			return true
		}
	}
	return false
}

func runTool(ctx context.Context, dir, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	return cmd.CombinedOutput()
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
	raw = strings.TrimSuffix(raw, ext)
	stem := sanitizeFilename(raw)
	if stem == "" {
		stem = "crate-" + shortID(req.BuildID)
	}
	return stem
}

func stringValue(values map[string]any, key string) string {
	s, _ := values[key].(string)
	return strings.TrimSpace(s)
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
	return id
}

func sanitizeFolder(raw string) string {
	raw = strings.ReplaceAll(raw, "\\", "/")
	var parts []string
	for _, seg := range strings.Split(raw, "/") {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "." || seg == ".." {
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
	return base
}

func uniqueEntry(folder, base, id string, used map[string]bool) string {
	candidate := base
	if folder != "" {
		candidate = folder + "/" + base
	}
	if !used[candidate] {
		used[candidate] = true
		return candidate
	}
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	candidate = fmt.Sprintf("%s-%s%s", stem, shortID(id), ext)
	if folder != "" {
		candidate = folder + "/" + candidate
	}
	for n := 2; used[candidate]; n++ {
		candidate = fmt.Sprintf("%s-%s-%d%s", stem, shortID(id), n, ext)
		if folder != "" {
			candidate = folder + "/" + candidate
		}
	}
	used[candidate] = true
	return candidate
}
