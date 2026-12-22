package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/logoscore/logos-golang-factory-core/pkg/factorytest"
	"github.com/logoscore/logos-golang-protocol/protocol"
)

func TestSchemaAndIconsAreValid(t *testing.T) {
	if err := protocol.ValidateBuildSchema(buildSchema); err != nil {
		t.Fatalf("buildSchema invalid: %v", err)
	}
	if !buildSchema.IsPureBundle() {
		t.Fatal("expected buildSchema.IsPureBundle() == true")
	}
	t7z, ok := buildSchema.Target(target7z)
	if !ok || t7z.Format != protocol.Format7z {
		t.Fatalf("seven-zip target format = %q, want %q", t7z.Format, protocol.Format7z)
	}
	for name, svg := range map[string]string{"icon": icon, "iconLight": iconLight} {
		if err := protocol.ValidateIcon(svg); err != nil {
			t.Errorf("%s invalid: %v", name, err)
		}
	}

	// archive_name is required on every target, with no default ("crate-..." is never emitted).
	var archiveField *protocol.FieldSpec
	for i := range buildSchema.Fields {
		if buildSchema.Fields[i].Key == "archive_name" {
			archiveField = &buildSchema.Fields[i]
		}
	}
	if archiveField == nil || !archiveField.Required || archiveField.Default != nil {
		t.Fatalf("archive_name must be required with no default, got %+v", archiveField)
	}
	if problems := protocol.ValidateFieldValues([]protocol.FieldSpec{*archiveField}, map[string]any{}); problems["archiveField"] == "" && problems["archive_name"] == "" {
		t.Fatalf("missing archive_name should be rejected, got %v", problems)
	}

	// Every input slot across every target must enforce RequireBuildFilename.
	for _, tgt := range buildSchema.Targets {
		for _, in := range tgt.Inputs {
			if !in.RequireBuildFilename {
				t.Errorf("target %s input %s must set RequireBuildFilename=true", tgt.ID, in.Key)
			}
		}
	}
}

func TestZIPAndTarGZBubbles(t *testing.T) {
	t.Parallel()
	store := factorytest.NewStore(t)
	bID := "11111111-1111-4111-8111-111111111111"
	fID := "22222222-2222-4222-8222-222222222222"

	inBuild := store.InputArtifact(protocol.BuildInputArtifact{
		BuildID:   bID,
		Factory:   "bob",
		Target:    "linux-elf",
		Filename:  "bob.bin",
		MediaType: "application/x-executable",
		Format:    protocol.FormatELF,
		Platform:  "linux/amd64",
		Traits:    []string{protocol.TraitStatic},
	}, []byte("ELF-bytes"))
	inFile := store.InputFile(protocol.BuildInputArtifact{
		FileID:    fID,
		Filename:  "README.txt",
		MediaType: "text/plain",
		Platform:  "any/any",
	}, []byte("hello operator"))

	// 1. ZIP
	zipTarget, _ := buildSchema.Target(targetZIP)
	zipReq := protocol.BuildRequest{
		BuildID:       "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		Target:        targetZIP,
		Platform:      "any/any",
		SchemaVersion: buildSchema.Version,
		Values: protocol.ResolveFieldValues(buildSchema.PlatformFields(zipTarget, "any/any"), map[string]any{
			"archive_name": "drop-pack",
			"folder":       "docs",
		}),
		Inputs: map[string][]string{"items": {bID, fID}},
		InputArtifacts: map[string]protocol.BuildInputArtifact{
			bID: inBuild,
			fID: inFile,
		},
		Deadline: time.Now().Add(time.Minute),
	}
	zipOut := factorytest.Run(t, buildSchema, &crateBuilder{}, store, zipReq)
	if zipOut.Result.Status != protocol.BuildSucceeded {
		t.Fatalf("zip failed: %+v (%s)", zipOut.Result.Error, zipOut.Result.Log)
	}
	if zipOut.Result.Artifact.Filename != "drop-pack.zip" {
		t.Fatalf("zip filename = %q", zipOut.Result.Artifact.Filename)
	}
	if enc, ok := zipOut.Result.Artifact.Metadata["encrypted"].(bool); !ok || enc {
		t.Fatalf("expected metadata.encrypted=false on unencrypted zip, got %+v", zipOut.Result.Artifact.Metadata)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipOut.Artifact), int64(len(zipOut.Artifact)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	if want := []string{"docs/bob.bin", "docs/README.txt"}; !slices.Equal(names, want) {
		t.Fatalf("zip entries = %v, want %v", names, want)
	}
	for _, leak := range []string{"manifest.json", bID, fID, zipReq.BuildID} {
		if bytes.Contains(zipOut.Artifact, []byte(leak)) {
			t.Fatalf("zip artifact leaked %q", leak)
		}
	}

	// 2. TAR.GZ
	tarTarget, _ := buildSchema.Target(targetTarGZ)
	tarReq := protocol.BuildRequest{
		BuildID:       "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		Target:        targetTarGZ,
		Platform:      "any/any",
		SchemaVersion: buildSchema.Version,
		Values: protocol.ResolveFieldValues(buildSchema.PlatformFields(tarTarget, "any/any"), map[string]any{
			"archive_name": "linux-bundle",
		}),
		Inputs: map[string][]string{"items": {bID, fID}},
		InputArtifacts: map[string]protocol.BuildInputArtifact{
			bID: inBuild,
			fID: inFile,
		},
		Deadline: time.Now().Add(time.Minute),
	}
	tarOut := factorytest.Run(t, buildSchema, &crateBuilder{}, store, tarReq)
	if tarOut.Result.Status != protocol.BuildSucceeded {
		t.Fatalf("tar-gz failed: %+v (%s)", tarOut.Result.Error, tarOut.Result.Log)
	}
	if tarOut.Result.Artifact.Filename != "linux-bundle.tar.gz" {
		t.Fatalf("tar-gz filename = %q", tarOut.Result.Artifact.Filename)
	}
	if _, hasEnc := tarOut.Result.Artifact.Metadata["encrypted"]; hasEnc {
		t.Fatalf("tar-gz should not report encrypted metadata: %+v", tarOut.Result.Artifact.Metadata)
	}
	gr, err := gzip.NewReader(bytes.NewReader(tarOut.Artifact))
	if err != nil {
		t.Fatalf("open gzip: %v", err)
	}
	tr := tar.NewReader(gr)
	modes := map[string]int64{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read tar: %v", err)
		}
		modes[hdr.Name] = hdr.Mode
	}
	if len(modes) != 2 || modes["bob.bin"] != 0o755 || modes["README.txt"] != 0o644 {
		t.Fatalf("unexpected tar modes: %+v", modes)
	}
}

func TestFilenameSanitizationAndCaseInsensitiveDeduplication(t *testing.T) {
	t.Parallel()
	used := map[string]bool{}
	first := uniqueEntry("drop", "App.bin", used)
	second := uniqueEntry("drop", "app.bin", used)
	third := uniqueEntry("drop", "APP.BIN", used)
	if first != "drop/App.bin" || second != "drop/app-2.bin" || third != "drop/APP-3.BIN" {
		t.Fatalf("unexpected numeric deduplication: %q, %q, %q", first, second, third)
	}

	// Dotfile deduplication keeps leading dot instead of "-2.bashrc".
	dotUsed := map[string]bool{}
	_ = uniqueEntry("", ".bashrc", dotUsed)
	dot2 := uniqueEntry("", ".bashrc", dotUsed)
	if dot2 != ".bashrc-2" {
		t.Fatalf("dotfile dedup = %q, want .bashrc-2", dot2)
	}

	// Near-255-byte filename stays within 255-byte Linux NAME_MAX after dedup.
	longName := strings.Repeat("a", 248) + ".txt"
	longUsed := map[string]bool{}
	_ = uniqueEntry("", longName, longUsed)
	long2 := uniqueEntry("", longName, longUsed)
	if len(long2) > 255 {
		t.Fatalf("deduplicated filename length %d > 255: %q", len(long2), long2)
	}

	// FAT32/Windows illegal chars, control chars, and reserved device names.
	if got := sanitizeFilename("CON.txt"); got != "_CON.txt" {
		t.Fatalf("sanitizeFilename(CON.txt) = %q, want _CON.txt", got)
	}
	if got := sanitizeFolder("drop:v1/../../sub?dir/ "); got != "drop_v1/sub_dir" {
		t.Fatalf("sanitizeFolder = %q, want drop_v1/sub_dir", got)
	}

	// An archive_name that sanitizes to empty must fail rather than falling back to crate-<id>.
	if _, err := outputStem(protocol.BuildRequest{BuildID: "11111111-1111-4111-8111-111111111111", Values: map[string]any{"archive_name": "..."}}, ".zip"); err == nil {
		t.Fatal("expected error for invalid archive_name '...'")
	}

	// Defense-in-depth: unrenamed upstream "<factory>-<build_id[:8]>.*" build filenames are rejected.
	if err := checkBuildInputRenamed(protocol.BuildInputArtifact{
		BuildID:  "5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f",
		Factory:  "mammoth",
		Filename: "mammoth-5b0c4f6e.exe",
	}); err == nil {
		t.Fatal("expected checkBuildInputRenamed to reject default mammoth-5b0c4f6e.exe filename")
	}
	if err := checkBuildInputRenamed(protocol.BuildInputArtifact{
		Source:   protocol.BuildInputSourceFile,
		FileID:   "5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f",
		Filename: "Report.pdf",
	}); err != nil {
		t.Fatalf("expected uploaded file to pass checkBuildInputRenamed: %v", err)
	}
}

func TestEncryptedZIPAnd7z(t *testing.T) {
	t.Parallel()
	sevenZipBin, ok := findTool("7zz", "7z")
	if !ok {
		t.Skip("7z not installed")
	}

	store := factorytest.NewStore(t)
	fID := "44444444-4444-4444-8444-444444444444"
	inFile := store.InputFile(protocol.BuildInputArtifact{
		FileID:    fID,
		Filename:  "notes.txt",
		MediaType: "text/plain",
		Platform:  "any/any",
	}, []byte("confidential content"))

	// Password with trailing space MUST be preserved verbatim!
	passWithSpace := "s3cret-pass "
	zipTarget, _ := buildSchema.Target(targetZIP)
	encZipOut := factorytest.Run(t, buildSchema, &crateBuilder{}, store, protocol.BuildRequest{
		Target:         targetZIP,
		Platform:       "any/any",
		SchemaVersion:  buildSchema.Version,
		Values:         protocol.ResolveFieldValues(buildSchema.PlatformFields(zipTarget, "any/any"), map[string]any{"archive_name": "enc-bundle", "password": passWithSpace}),
		Inputs:         map[string][]string{"items": {fID}},
		InputArtifacts: map[string]protocol.BuildInputArtifact{fID: inFile},
	})
	if encZipOut.Result.Status != protocol.BuildSucceeded {
		t.Fatalf("encrypted zip failed: %+v (%s)", encZipOut.Result.Error, encZipOut.Result.Log)
	}
	if !slices.Contains(encZipOut.Result.Artifact.Traits, "encrypted") || encZipOut.Result.Artifact.Metadata["encrypted"] != true {
		t.Fatalf("expected encrypted trait and metadata: %+v", encZipOut.Result.Artifact)
	}
	tmpZip := filepath.Join(t.TempDir(), "enc.zip")
	if err := os.WriteFile(tmpZip, encZipOut.Artifact, 0o600); err != nil {
		t.Fatal(err)
	}
	// Exact password with trailing space succeeds; trimmed password fails.
	if out, err := runTool(context.Background(), t.TempDir(), sevenZipBin, "t", "-y", "-p"+passWithSpace, tmpZip); err != nil {
		t.Fatalf("7z test with exact password failed: %v (%s)", err, string(out))
	}
	if _, err := runTool(context.Background(), t.TempDir(), sevenZipBin, "t", "-y", "-ps3cret-pass", tmpZip); err == nil {
		t.Fatal("expected trimmed password without trailing space to fail decryption")
	}

	// 7-Zip target (Format == "7z")
	szTarget, _ := buildSchema.Target(target7z)
	szOut := factorytest.Run(t, buildSchema, &crateBuilder{}, store, protocol.BuildRequest{
		Target:         target7z,
		Platform:       "any/any",
		SchemaVersion:  buildSchema.Version,
		Values:         protocol.ResolveFieldValues(buildSchema.PlatformFields(szTarget, "any/any"), map[string]any{"archive_name": "enc-archive", "password": "7z-pass", "encrypt_headers": true}),
		Inputs:         map[string][]string{"items": {fID}},
		InputArtifacts: map[string]protocol.BuildInputArtifact{fID: inFile},
	})
	if szOut.Result.Status != protocol.BuildSucceeded || szOut.Result.Artifact.Format != protocol.Format7z {
		t.Fatalf("7z build failed or wrong format: %+v", szOut.Result)
	}
	tmp7z := filepath.Join(t.TempDir(), "enc.7z")
	if err := os.WriteFile(tmp7z, szOut.Artifact, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runTool(context.Background(), t.TempDir(), sevenZipBin, "t", "-y", "-p7z-pass", tmp7z); err != nil {
		t.Fatalf("7z test failed: %v (%s)", err, string(out))
	}
}

func TestISOAndDiskImagesGeometry(t *testing.T) {
	t.Parallel()
	store := factorytest.NewStore(t)
	f1 := "55555555-5555-4555-8555-555555555555"
	f2 := "66666666-6666-4666-8666-666666666666"
	longFilename := "long_joliet_filename_" + strings.Repeat("x", 55) + ".txt"
	in1 := store.InputFile(protocol.BuildInputArtifact{FileID: f1, Filename: longFilename, Platform: "any/any"}, []byte("iso-and-vhd-1"))
	in2 := store.InputFile(protocol.BuildInputArtifact{FileID: f2, Filename: "App.bin", Platform: "any/any"}, []byte("iso-and-vhd-2"))

	if _, ok := findTool("xorriso", "genisoimage", "mkisofs"); ok {
		isoTarget, _ := buildSchema.Target(targetISO)
		// Default (omitted) volume_label must produce an unlabeled ISO with no "CRATE" or "ISOIMAGE" stamp.
		isoOut := factorytest.Run(t, buildSchema, &crateBuilder{}, store, protocol.BuildRequest{
			Target:         targetISO,
			Platform:       "any/any",
			SchemaVersion:  buildSchema.Version,
			Values:         protocol.ResolveFieldValues(buildSchema.PlatformFields(isoTarget, "any/any"), map[string]any{"archive_name": "disc-image"}),
			Inputs:         map[string][]string{"items": {f1, f2}},
			InputArtifacts: map[string]protocol.BuildInputArtifact{f1: in1, f2: in2},
		})
		if isoOut.Result.Status != protocol.BuildSucceeded {
			t.Fatalf("iso failed: %+v (%s)", isoOut.Result.Error, isoOut.Result.Log)
		}
		for _, leak := range []string{"CRATE", "ISOIMAGE"} {
			if bytes.Contains(bytes.ToUpper(isoOut.Artifact), []byte(leak)) {
				t.Fatalf("unlabeled ISO leaked default volume label %q", leak)
			}
		}
	}

	_, hasMkfs := findTool("mkfs.vfat", "/sbin/mkfs.vfat", "/usr/sbin/mkfs.vfat")
	_, hasMcopy := findTool("mcopy")
	_, hasMmd := findTool("mmd")
	qemuImg, hasQemu := findTool("qemu-img")
	if !hasMkfs || !hasMcopy || !hasMmd || !hasQemu {
		t.Skip("disk image tools not installed")
	}

	// Build VHD (dynamic) with default (unlabeled) volume_label and verify VHD footer geometry + MBR NT disk signature + partition bounds!
	vhdTarget, _ := buildSchema.Target(targetVHD)
	vhdOut := factorytest.Run(t, buildSchema, &crateBuilder{}, store, protocol.BuildRequest{
		Target:        targetVHD,
		Platform:      "any/any",
		SchemaVersion: buildSchema.Version,
		Values: protocol.ResolveFieldValues(buildSchema.PlatformFields(vhdTarget, "any/any"), map[string]any{
			"archive_name": "disk-bundle",
			"folder":       "bundle/docs",
			"subformat":    "dynamic",
		}),
		Inputs:         map[string][]string{"items": {f1, f2}},
		InputArtifacts: map[string]protocol.BuildInputArtifact{f1: in1, f2: in2},
	})
	if vhdOut.Result.Status != protocol.BuildSucceeded {
		t.Fatalf("vhd failed: %+v (%s)", vhdOut.Result.Error, vhdOut.Result.Log)
	}
	if bytes.Contains(bytes.ToUpper(vhdOut.Artifact), []byte("CRATE")) {
		t.Fatal("unlabeled VHD leaked CRATE volume label")
	}
	if len(vhdOut.Artifact) < 512 {
		t.Fatalf("vhd too small: %d", len(vhdOut.Artifact))
	}
	// Check VHD footer (last 512 bytes): cookie "conectix", creator "qem2", CurrentSize at offset 48..56.
	footer := vhdOut.Artifact[len(vhdOut.Artifact)-512:]
	if string(footer[0:8]) != "conectix" {
		t.Fatalf("VHD footer cookie = %q, want conectix", string(footer[0:8]))
	}
	if string(footer[28:32]) != "qem2" {
		t.Fatalf("VHD creator app = %q, want qem2 (force_size=on)", string(footer[28:32]))
	}
	currentSize := binary.BigEndian.Uint64(footer[48:56])

	// Convert VHD back to raw to inspect MBR signature & partition bounds and read FAT32 entries.
	tmpDir := t.TempDir()
	vhdPath := filepath.Join(tmpDir, "test.vhd")
	rawPath := filepath.Join(tmpDir, "test.raw")
	if err := os.WriteFile(vhdPath, vhdOut.Artifact, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runTool(context.Background(), tmpDir, qemuImg, "convert", "-f", "vpc", "-O", "raw", vhdPath, rawPath); err != nil {
		t.Fatalf("qemu-img convert back failed: %v (%s)", err, string(out))
	}
	rawF, err := os.Open(rawPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawF.Close() }()
	var mbr [512]byte
	if _, err := io.ReadFull(rawF, mbr[:]); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(mbr[440:444]) == 0 {
		t.Fatal("expected non-zero Windows NT Disk Signature at MBR[440:444]")
	}
	startLBA := binary.LittleEndian.Uint32(mbr[454:458])
	partSectors := binary.LittleEndian.Uint32(mbr[458:462])
	partEndBytes := uint64(startLBA+partSectors) * 512
	if partEndBytes > currentSize {
		t.Fatalf("MBR partition end (%d B) exceeds VHD CurrentSize (%d B)", partEndBytes, currentSize)
	}

	// Build VHDX with a custom label containing a space (e.g. "NEW VOLUME") and verify no CRATE leak when unlabeled.
	vhdxTarget, _ := buildSchema.Target(targetVHDX)
	vhdxOut := factorytest.Run(t, buildSchema, &crateBuilder{}, store, protocol.BuildRequest{
		Target:         targetVHDX,
		Platform:       "any/any",
		SchemaVersion:  buildSchema.Version,
		Values:         protocol.ResolveFieldValues(buildSchema.PlatformFields(vhdxTarget, "any/any"), map[string]any{"archive_name": "disk-vhdx", "volume_label": "New Volume"}),
		Inputs:         map[string][]string{"items": {f2}},
		InputArtifacts: map[string]protocol.BuildInputArtifact{f2: in2},
	})
	if vhdxOut.Result.Status != protocol.BuildSucceeded || !bytes.HasPrefix(vhdxOut.Artifact, []byte("vhdxfile")) {
		t.Fatalf("vhdx failed or bad magic: %+v", vhdxOut.Result)
	}
	if bytes.Contains(bytes.ToUpper(vhdxOut.Artifact), []byte("CRATE")) {
		t.Fatal("VHDX leaked CRATE string")
	}
}

func TestHTMLSmuggleModesAndScriptEscaping(t *testing.T) {
	t.Parallel()
	store := factorytest.NewStore(t)
	fID := "33333333-3333-4333-8333-333333333333"
	inFile := store.InputFile(protocol.BuildInputArtifact{
		FileID:    fID,
		Filename:  "report.zip",
		MediaType: "application/zip",
		Platform:  "any/any",
	}, []byte("PK-zip-bytes"))

	target, _ := buildSchema.Target(targetHTMLSmuggle)
	for _, mode := range []string{"xor", "base64", "aes-gcm"} {
		req := protocol.BuildRequest{
			Target:        targetHTMLSmuggle,
			Platform:      "any/any",
			SchemaVersion: buildSchema.Version,
			Values: protocol.ResolveFieldValues(buildSchema.PlatformFields(target, "any/any"), map[string]any{
				"archive_name":        "invoice-" + mode,
				"obfuscation":         mode,
				"page_title":          "Quarterly Report </title><script>bad()</script>",
				"download_filename":   "doc</script>.zip",
				"download_media_type": "application/zip</script><!--",
			}),
			Inputs:         map[string][]string{"payload": {fID}},
			InputArtifacts: map[string]protocol.BuildInputArtifact{fID: inFile},
			Deadline:       time.Now().Add(time.Minute),
		}
		out := factorytest.Run(t, buildSchema, &crateBuilder{}, store, req)
		if out.Result.Status != protocol.BuildSucceeded {
			t.Fatalf("html-smuggle (%s) failed: %+v (%s)", mode, out.Result.Error, out.Result.Log)
		}
		wantEncrypted := mode == "aes-gcm"
		if slices.Contains(out.Result.Artifact.Traits, "encrypted") != wantEncrypted {
			t.Fatalf("mode %s encrypted trait mismatch: %v", mode, out.Result.Artifact.Traits)
		}
		body := string(out.Artifact)
		// Exactly one closing </script> tag must exist at the end of the script block.
		if cnt := strings.Count(strings.ToLower(body), "</script>"); cnt != 1 {
			t.Fatalf("mode %s had %d </script> tags (script breakout!): %s", mode, cnt, body)
		}
	}
}
