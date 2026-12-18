package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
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
	for name, svg := range map[string]string{"icon": icon, "iconLight": iconLight} {
		if err := protocol.ValidateIcon(svg); err != nil {
			t.Errorf("%s invalid: %v", name, err)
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
		Filename:  "notes.txt",
		MediaType: "text/plain",
		Platform:  "any/any",
		Metadata:  map[string]any{"entry_name": "README.txt"},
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
	zr, err := zip.NewReader(bytes.NewReader(zipOut.Artifact), int64(len(zipOut.Artifact)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	for _, want := range []string{"docs/bob.bin", "docs/README.txt", "docs/manifest.json"} {
		if !slices.Contains(names, want) {
			t.Fatalf("zip missing %q; got %v", want, names)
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
	if modes["bob.bin"] != 0o755 || modes["README.txt"] != 0o644 {
		t.Fatalf("unexpected tar modes: %+v", modes)
	}
}

func TestHTMLSmuggle(t *testing.T) {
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
	req := protocol.BuildRequest{
		BuildID:       "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		Target:        targetHTMLSmuggle,
		Platform:      "any/any",
		SchemaVersion: buildSchema.Version,
		Values: protocol.ResolveFieldValues(buildSchema.PlatformFields(target, "any/any"), map[string]any{
			"archive_name": "invoice",
			"obfuscation":  "aes-gcm",
			"page_title":   "Quarterly Report",
		}),
		Inputs:         map[string][]string{"payload": {fID}},
		InputArtifacts: map[string]protocol.BuildInputArtifact{fID: inFile},
		Deadline:       time.Now().Add(time.Minute),
	}
	out := factorytest.Run(t, buildSchema, &crateBuilder{}, store, req)
	if out.Result.Status != protocol.BuildSucceeded {
		t.Fatalf("html-smuggle failed: %+v (%s)", out.Result.Error, out.Result.Log)
	}
	if out.Result.Artifact.Filename != "invoice.html" || !slices.Contains(out.Result.Artifact.Traits, "encrypted") {
		t.Fatalf("unexpected html artifact: %+v", out.Result.Artifact)
	}
	body := string(out.Artifact)
	if !strings.Contains(body, "Quarterly Report") || !strings.Contains(body, "AES-GCM") || !strings.Contains(body, `"report.zip"`) {
		t.Fatalf("unexpected HTML output:\n%s", body)
	}
}
