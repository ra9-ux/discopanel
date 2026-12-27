package provisioner

import (
	"archive/zip"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
)

const packravenTestSHA1 = "0123456789abcdef0123456789abcdef01234567"

func packravenTestRow(size, downloadURL, rel string) string {
	return packravenTestSHA1 + "\t" + size + "\t" + downloadURL + "\t" + rel + "\n"
}

func TestParsePackravenManifest(t *testing.T) {
	data := "\xef\xbb\xbf# generated manifest\r\n\r\n" +
		strings.ToUpper(packravenTestSHA1) + "\t123\thttps://example.com/mod%20one.jar\tmods/mod one.jar\r\n" +
		packravenTestRow("0", "https://example.com/test.zip?version=1", "datapacks/test.zip")
	files, err := parsePackravenManifest([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("got %d files; want 2", len(files))
	}
	want := packravenFile{
		SHA1: packravenTestSHA1,
		Size: 123,
		URL:  "https://example.com/mod%20one.jar",
		Path: "mods/mod one.jar",
	}
	if files[0] != want || files[1].Size != 0 || files[1].Path != "datapacks/test.zip" {
		t.Fatalf("unexpected manifest: %+v", files)
	}
	files, err = parsePackravenManifest([]byte("# no remote downloads\n"))
	if err != nil || len(files) != 0 {
		t.Fatalf("empty manifest: %v, %v", files, err)
	}
}

func TestParsePackravenManifestInvalid(t *testing.T) {
	validURL := "https://example.com/a.jar"
	row := func(rel string) string { return packravenTestRow("123", validURL, rel) }
	for _, tc := range []struct {
		name string
		data string
	}{
		{"missing field", "abcdef\t123\thttps://example.com/a.jar\n"},
		{"extra field", strings.TrimSuffix(row("mods/a.jar"), "\n") + "\textra\n"},
		{"invalid hash", strings.Replace(row("mods/a.jar"), packravenTestSHA1, "invalid", 1)},
		{"negative size", packravenTestRow("-1", validURL, "mods/a.jar")},
		{"signed size", packravenTestRow("+1", validURL, "mods/a.jar")},
		{"invalid size", packravenTestRow("1.2", validURL, "mods/a.jar")},
		{"size overflow", packravenTestRow("9223372036854775808", validURL, "mods/a.jar")},
		{"total size overflow", packravenTestRow("9223372036854775807", validURL, "mods/a.jar") + row("mods/b.jar")},
		{"total download size limit", packravenTestRow("17179869184", validURL, "mods/a.jar") + row("mods/b.jar")},
		{"empty URL", packravenTestRow("1", "", "mods/a.jar")},
		{"insecure URL", packravenTestRow("1", "http://example.com/a.jar", "mods/a.jar")},
		{"credentials", packravenTestRow("1", "https://user:pass@example.com/a.jar", "mods/a.jar")},
		{"fragment", packravenTestRow("1", validURL+"#x", "mods/a.jar")},
		{"localhost", packravenTestRow("1", "https://localhost/a.jar", "mods/a.jar")},
		{"private IP", packravenTestRow("1", "https://192.168.0.1/a.jar", "mods/a.jar")},
		{"link local", packravenTestRow("1", "https://169.254.169.254/a.jar", "mods/a.jar")},
		{"IPv6 loopback", packravenTestRow("1", "https://[::1]/a.jar", "mods/a.jar")},
		{"private hostname", packravenTestRow("1", "https://admin.internal/a.jar", "mods/a.jar")},
		{"missing host", packravenTestRow("1", "https:///a.jar", "mods/a.jar")},
		{"traversal", row("mods/../../a.jar")},
		{"absolute path", row("/mods/a.jar")},
		{"backslash", row("mods/..\\a.jar")},
		{"drive path", row("mods/C:/a.jar")},
		{"noncanonical path", row("mods/./a.jar")},
		{"directory path", row("mods/a/")},
		{"unexpected directory", row("config/a.jar")},
		{"control character", row("mods/a\x00.jar")},
		{"duplicate path", row("mods/a.jar") + row("mods/a.jar")},
		{"case collision", row("mods/a.jar") + row("mods/A.jar")},
		{"file directory collision", row("mods/dir") + row("mods/dir/a.jar")},
		{"invalid UTF8", row("mods/\xff.jar")},
		{"oversized line", row("mods/" + strings.Repeat("a", maxPackravenManifestLine))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if files, err := parsePackravenManifest([]byte(tc.data)); err == nil {
				t.Fatalf("accepted invalid manifest with %d files", len(files))
			}
		})
	}
}

type packravenTestEntry struct {
	name string
	body string
	mode fs.FileMode
}

func writePackravenTestArchive(t *testing.T, entries ...packravenTestEntry) string {
	t.Helper()
	archive := filepath.Join(t.TempDir(), "pack.zip")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(f)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		if entry.mode != 0 {
			header.SetMode(entry.mode)
		}
		w, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return archive
}

func TestInspectPackravenArchive(t *testing.T) {
	row := packravenTestRow("123", "https://example.com/a.jar", "mods/a.jar")
	for _, tc := range []struct {
		name    string
		entries []packravenTestEntry
		format  string
		prefix  string
		count   int
	}{
		{"current", []packravenTestEntry{{name: packravenDownloadList, body: row}}, PackFormatPackraven, "", 1},
		{"legacy", []packravenTestEntry{{name: packravenLegacyDownloadList, body: row}}, PackFormatPackraven, "", 1},
		{"wrapped", []packravenTestEntry{{name: "pack/" + packravenDownloadList, body: row}, {name: "pack/run.sh", body: "#!/bin/sh"}}, PackFormatPackraven, "pack/", 1},
		{"both layouts", []packravenTestEntry{{name: packravenDownloadList, body: row}, {name: packravenLegacyDownloadList, body: "stale"}}, PackFormatPackraven, "", 1},
		{"empty list", []packravenTestEntry{{name: packravenDownloadList, body: "# empty"}}, PackFormatPackraven, "", 0},
		{"bundled", []packravenTestEntry{{name: "packraven/forge-1.20.1-47.4.20-installer.jar", body: packravenTestForgeJar(t)}, {name: "user_jvm_args.txt"}, {name: "run.sh"}}, PackFormatPackraven, "", 0},
		{"ordinary server pack", []packravenTestEntry{{name: "run.sh"}, {name: "mods/a.jar"}, {name: "user_jvm_args.txt"}}, PackFormatServerPack, "", 0},
		{"unrelated downloads.txt", []packravenTestEntry{{name: "downloads.txt", body: row}}, PackFormatServerPack, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := writePackravenTestArchive(t, tc.entries...)
			inspection, err := InspectPackArchive(archive)
			if err != nil {
				t.Fatal(err)
			}
			if inspection.Format != tc.format {
				t.Fatalf("got format %q; want %q", inspection.Format, tc.format)
			}
			reader, err := zip.OpenReader(archive)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			manifest, err := readPackravenManifest(&reader.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if tc.format != PackFormatPackraven {
				if manifest != nil {
					t.Fatal("ordinary archive was detected as Packraven")
				}
				return
			}
			if manifest == nil || manifest.Prefix != tc.prefix || len(manifest.Files) != tc.count {
				t.Fatalf("unexpected manifest: %+v", manifest)
			}
		})
	}
}

func TestInspectMalformedPackravenArchive(t *testing.T) {
	row := packravenTestRow("123", "https://example.com/a.jar", "mods/a.jar")
	for _, tc := range []struct {
		name    string
		entries []packravenTestEntry
	}{
		{"invalid manifest", []packravenTestEntry{{name: packravenDownloadList, body: "invalid"}}},
		{"duplicate manifest", []packravenTestEntry{{name: packravenDownloadList, body: row}, {name: packravenDownloadList, body: row}}},
		{"directory manifest", []packravenTestEntry{{name: packravenDownloadList + "/"}}},
		{"symlink manifest", []packravenTestEntry{{name: packravenDownloadList, body: "other", mode: fs.ModeSymlink | 0777}}},
		{"missing manifest", []packravenTestEntry{{name: "packraven/download.sh"}}},
		{"oversized manifest", []packravenTestEntry{{name: packravenDownloadList, body: strings.Repeat("a", maxPackravenManifestBytes+1)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := writePackravenTestArchive(t, tc.entries...)
			if inspection, err := InspectPackArchive(archive); err == nil {
				t.Fatalf("accepted malformed archive: %+v", inspection)
			}
		})
	}
}

func TestInstallPackravenRequiresPinnedRuntimeBeforeDownloads(t *testing.T) {
	for _, tc := range []struct{ name, manifest string }{
		{"remote files", packravenTestRow("123", "https://example.com/a.jar", "mods/a.jar")},
		{"empty manifest", "# all mods bundled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := writePackravenTestArchive(t,
				packravenTestEntry{name: packravenDownloadList, body: tc.manifest},
				packravenTestEntry{name: "other-installer.jar", body: "unrecognized installer"},
			)
			p := testProvisioner(t)
			server := &v1.Server{Name: "packraven", DataPath: t.TempDir()}
			result, err := p.installPackArchive(t.Context(), server, &v1.ServerProperties{}, archive, packInstallOpts{})
			if result != nil || !errors.Is(err, errNoLaunchTarget) || !strings.Contains(err.Error(), "Packraven") {
				t.Fatalf("expected explicit missing-runtime error, got %v, %v", result, err)
			}
			packravenTestAbsent(t, server.DataPath, "other-installer.jar")
		})
	}
}
