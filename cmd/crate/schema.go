package main

import "github.com/logoscore/logos-golang-protocol/protocol"

const (
	targetZIP         = "zip"
	targetTarGZ       = "tar-gz"
	target7z          = "seven-zip"
	targetRAR         = "rar"
	targetISO         = "iso"
	targetVHD         = "vhd"
	targetVHDX        = "vhdx"
	targetHTMLSmuggle = "html-smuggle"
)

var multiItemInputs = []protocol.BuildInput{
	{
		Key:         "items",
		Label:       "Artifacts & files",
		Description: "One or more succeeded build artifacts or uploaded files to pack into the container.",
		Required:    true,
		Multiple:    true,
		MaxItems:    16,
		AllowFiles:  true,
	},
}

var containerMetadata = []protocol.FieldSpec{
	{
		Key: "file_count", Type: protocol.FieldInt, Label: "Files packed", Group: "Container", Order: 1, Required: true,
		Description: "Number of file entries packed into the container.",
	},
	{
		Key: "uncompressed_size", Type: protocol.FieldBytes, Label: "Uncompressed size", Group: "Container", Order: 2, Required: true,
		Description: "Total uncompressed size of the entries packed into the container.",
	},
	{
		Key: "entries", Type: protocol.FieldString, Format: protocol.FormatMultiline, Label: "Contents", Group: "Container", Order: 3, Required: true,
		Description: "Relative paths of the files inside the container.",
	},
}

var encryptableContainerMetadata = append(append([]protocol.FieldSpec{}, containerMetadata...), protocol.FieldSpec{
	Key: "encrypted", Type: protocol.FieldBool, Label: "Password protected", Group: "Container", Order: 4,
	Description: "Whether the archive was encrypted with a password.",
})

var htmlObfuscationOptions = []protocol.EnumOption{
	{Value: "xor", Label: "XOR + Base64 (works on file:// and HTTP)"},
	{Value: "aes-gcm", Label: "AES-256-GCM (Web Crypto, requires HTTPS or localhost)"},
	{Value: "base64", Label: "Plain Base64"},
}

func folderField(order int) protocol.FieldSpec {
	return protocol.FieldSpec{
		Key: "folder", Type: protocol.FieldString, Label: "Root folder", MaxLength: 100, Order: order,
		Description: "Optional folder inside the container to place the files under (e.g. documents).",
	}
}

func manifestField(order int, def bool) protocol.FieldSpec {
	return protocol.FieldSpec{
		Key: "include_manifest", Type: protocol.FieldBool, Label: "Include manifest.json", Default: def, Order: order,
		Description: "Include a manifest.json listing each packed artifact's filename, format, platform, and SHA-256.",
	}
}

func passwordField(order int) protocol.FieldSpec {
	return protocol.FieldSpec{
		Key: "password", Type: protocol.FieldSecret, Label: "Password", Group: "Encryption", MaxLength: 128, Order: order,
		Description: "Optional password to encrypt the archive. Leave empty for an unencrypted archive.",
	}
}

var buildSchema = protocol.BuildSchema{
	SchemaVersion: protocol.BuildSchemaV3,
	Version:       1,
	Fields: []protocol.FieldSpec{
		{
			Key: "archive_name", Type: protocol.FieldString, Label: "Output name", MaxLength: 100, Order: 1,
			Description: "Optional filename stem (without extension). Defaults to crate-<id>.",
		},
	},
	Targets: []protocol.BuildTarget{
		{
			ID:             targetZIP,
			Kind:           protocol.BuildKindBundle,
			Label:          "ZIP archive",
			Format:         protocol.FormatZip,
			Platforms:      []string{"any/any"},
			Traits:         []string{"archive"},
			OptionalTraits: []string{"encrypted", "nested"},
			Description:    "Packs builds or uploaded files into a ZIP archive, with optional AES-256 or ZipCrypto password protection.",
			Inputs:         multiItemInputs,
			Fields: []protocol.FieldSpec{
				folderField(2),
				{
					Key: "compression", Type: protocol.FieldEnum, Label: "Compression", Default: "deflate", Order: 3,
					Options: []protocol.EnumOption{
						{Value: "deflate", Label: "Deflate (compressed)"},
						{Value: "store", Label: "Store (uncompressed)"},
					},
				},
				manifestField(4, true),
				passwordField(5),
				{
					Key: "encryption", Type: protocol.FieldEnum, Label: "ZIP encryption", Group: "Encryption", Default: "aes256", Order: 6,
					Description: "Applied when a password is set. ZipCrypto opens natively in Windows Explorer; AES-256 is stronger.",
					Options: []protocol.EnumOption{
						{Value: "aes256", Label: "AES-256"},
						{Value: "zipcrypto", Label: "ZipCrypto (legacy Windows compatibility)"},
					},
				},
			},
			Metadata: encryptableContainerMetadata,
		},
		{
			ID:             targetTarGZ,
			Kind:           protocol.BuildKindBundle,
			Label:          "TAR.GZ archive",
			Format:         protocol.FormatTarGZ,
			Platforms:      []string{"any/any"},
			Traits:         []string{"archive"},
			OptionalTraits: []string{"nested"},
			Description:    "Packs builds or uploaded files into a gzipped tarball, preserving executable permissions on Linux binaries.",
			Inputs:         multiItemInputs,
			Fields: []protocol.FieldSpec{
				folderField(2),
				{
					Key: "compression_level", Type: protocol.FieldEnum, Label: "Compression level", Default: "default", Order: 3,
					Options: []protocol.EnumOption{
						{Value: "default", Label: "Default"},
						{Value: "fast", Label: "Fast"},
						{Value: "best", Label: "Best (smallest)"},
					},
				},
				manifestField(4, true),
			},
			Metadata: containerMetadata,
		},
		{
			ID:             target7z,
			Kind:           protocol.BuildKindBundle,
			Label:          "7-Zip archive",
			Format:         protocol.Format7z,
			Platforms:      []string{"any/any"},
			Traits:         []string{"archive"},
			OptionalTraits: []string{"encrypted", "nested"},
			Description:    "Packs builds or uploaded files into a 7z archive with LZMA2 compression and optional AES-256 + header encryption.",
			Inputs:         multiItemInputs,
			Fields: []protocol.FieldSpec{
				folderField(2),
				{
					Key: "compression_level", Type: protocol.FieldEnum, Label: "Compression level", Default: "5", Order: 3,
					Options: []protocol.EnumOption{
						{Value: "0", Label: "Store (0)"},
						{Value: "1", Label: "Fast (1)"},
						{Value: "5", Label: "Normal (5)"},
						{Value: "9", Label: "Ultra (9)"},
					},
				},
				manifestField(4, true),
				passwordField(5),
				{
					Key: "encrypt_headers", Type: protocol.FieldBool, Label: "Encrypt filenames (headers)", Group: "Encryption", Default: true, Order: 6,
					Description: "Hide archive filenames when a password is set (-mhe=on).",
				},
			},
			Metadata: encryptableContainerMetadata,
		},
		{
			ID:             targetRAR,
			Kind:           protocol.BuildKindBundle,
			Label:          "RAR archive",
			Format:         protocol.FormatRAR,
			Platforms:      []string{"any/any"},
			Traits:         []string{"archive"},
			OptionalTraits: []string{"encrypted", "nested"},
			Description:    "Packs builds or uploaded files into a RAR archive with optional password and header encryption.",
			Inputs:         multiItemInputs,
			Fields: []protocol.FieldSpec{
				folderField(2),
				{
					Key: "compression_level", Type: protocol.FieldEnum, Label: "Compression level", Default: "3", Order: 3,
					Options: []protocol.EnumOption{
						{Value: "0", Label: "Store (0)"},
						{Value: "1", Label: "Fastest (1)"},
						{Value: "3", Label: "Normal (3)"},
						{Value: "5", Label: "Best (5)"},
					},
				},
				manifestField(4, true),
				passwordField(5),
				{
					Key: "encrypt_headers", Type: protocol.FieldBool, Label: "Encrypt filenames (headers)", Group: "Encryption", Default: true, Order: 6,
					Description: "Hide archive filenames when a password is set (-hp).",
				},
			},
			Metadata: encryptableContainerMetadata,
		},
		{
			ID:             targetISO,
			Kind:           protocol.BuildKindBundle,
			Label:          "ISO disk image",
			Format:         protocol.FormatISO,
			Platforms:      []string{"any/any"},
			Traits:         []string{"disk-image"},
			OptionalTraits: []string{"nested"},
			Description:    "Creates a mountable ISO-9660 / Joliet / Rock Ridge disk image containing the selected artifacts or files.",
			Inputs:         multiItemInputs,
			Fields: []protocol.FieldSpec{
				{
					Key: "volume_label", Type: protocol.FieldString, Label: "Volume label", Default: "CRATE", MaxLength: 32, Order: 2,
					Description: "Drive label shown when the ISO is mounted.",
				},
				folderField(3),
				manifestField(4, false),
			},
			Metadata: containerMetadata,
		},
		{
			ID:             targetVHD,
			Kind:           protocol.BuildKindBundle,
			Label:          "VHD disk image",
			Format:         protocol.FormatVHD,
			Platforms:      []string{"any/any"},
			Traits:         []string{"disk-image"},
			OptionalTraits: []string{"nested"},
			Description:    "Creates a Windows-mountable VHD virtual disk with an MBR FAT32 partition containing the selected artifacts or files.",
			Inputs:         multiItemInputs,
			Fields: []protocol.FieldSpec{
				{
					Key: "volume_label", Type: protocol.FieldString, Label: "Volume label", Default: "CRATE", MaxLength: 11, Order: 2,
					Description: "FAT32 volume label (up to 11 ASCII characters).",
				},
				folderField(3),
				{
					Key: "subformat", Type: protocol.FieldEnum, Label: "VHD subformat", Default: "dynamic", Order: 4,
					Options: []protocol.EnumOption{
						{Value: "dynamic", Label: "Dynamic (smaller file)"},
						{Value: "fixed", Label: "Fixed size"},
					},
				},
				manifestField(5, false),
			},
			Metadata: containerMetadata,
		},
		{
			ID:             targetVHDX,
			Kind:           protocol.BuildKindBundle,
			Label:          "VHDX disk image",
			Format:         protocol.FormatVHDX,
			Platforms:      []string{"any/any"},
			Traits:         []string{"disk-image"},
			OptionalTraits: []string{"nested"},
			Description:    "Creates a Windows-mountable VHDX virtual disk with an MBR FAT32 partition containing the selected artifacts or files.",
			Inputs:         multiItemInputs,
			Fields: []protocol.FieldSpec{
				{
					Key: "volume_label", Type: protocol.FieldString, Label: "Volume label", Default: "CRATE", MaxLength: 11, Order: 2,
					Description: "FAT32 volume label (up to 11 ASCII characters).",
				},
				folderField(3),
				manifestField(4, false),
			},
			Metadata: containerMetadata,
		},
		{
			ID:             targetHTMLSmuggle,
			Kind:           protocol.BuildKindBundle,
			Label:          "HTML smuggling page",
			Format:         protocol.FormatHTML,
			Platforms:      []string{"any/any"},
			Traits:         []string{"web"},
			OptionalTraits: []string{"encrypted"},
			Description:    "Embeds a single build artifact or uploaded file into a self-contained HTML5 page that decodes and downloads it client-side.",
			Inputs: []protocol.BuildInput{
				{
					Key:         "payload",
					Label:       "Payload artifact or file",
					Description: "The build artifact or uploaded file to embed inside the HTML page (up to 64 MiB).",
					Required:    true,
					Multiple:    false,
					AllowFiles:  true,
					MaxFileSize: 64 << 20,
				},
			},
			Fields: []protocol.FieldSpec{
				{
					Key: "download_filename", Type: protocol.FieldString, Label: "Download filename", MaxLength: 120, Order: 2,
					Description: "Filename the browser saves the payload as. Defaults to the input's filename.",
				},
				{
					Key: "download_media_type", Type: protocol.FieldString, Label: "Blob MIME type", Default: "application/octet-stream", MaxLength: 120, Order: 3,
				},
				{
					Key: "obfuscation", Type: protocol.FieldEnum, Label: "Payload encoding", Default: "xor", Order: 4,
					Options: htmlObfuscationOptions,
				},
				{
					Key: "auto_download", Type: protocol.FieldBool, Label: "Auto-download on open", Default: true, Order: 5,
				},
				{
					Key: "page_title", Type: protocol.FieldString, Label: "Page title", Group: "Presentation", Default: "Document Download", MaxLength: 120, Order: 6,
				},
				{
					Key: "heading", Type: protocol.FieldString, Label: "Heading", Group: "Presentation", Default: "Your download is ready", MaxLength: 160, Order: 7,
				},
				{
					Key: "message", Type: protocol.FieldString, Format: protocol.FormatMultiline, Label: "Message", Group: "Presentation",
					Default: "If the download does not start automatically, click the button below.", MaxLength: 1000, Order: 8,
				},
			},
			Metadata: []protocol.FieldSpec{
				{
					Key: "embedded_filename", Type: protocol.FieldString, Label: "Embedded filename", Group: "Payload", Order: 1, Required: true,
				},
				{
					Key: "embedded_size", Type: protocol.FieldBytes, Label: "Embedded size", Group: "Payload", Order: 2, Required: true,
				},
				{
					Key: "embedded_sha256", Type: protocol.FieldString, Label: "Embedded SHA-256", Group: "Payload", Order: 3, Required: true,
				},
				{
					Key: "obfuscation", Type: protocol.FieldEnum, Label: "Encoding", Group: "Payload", Order: 4, Required: true,
					Options: htmlObfuscationOptions,
				},
			},
		},
	},
}
