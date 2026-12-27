package provisioner

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
)

// Synthetic JARs carry only the same metadata files as the official artifacts.
// Tests do not download or execute real installers.
func packravenTestRuntimeJar(t *testing.T, entries ...packravenTestEntry) string {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, entry := range entries {
		h := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		if entry.mode != 0 {
			h.SetMode(entry.mode)
		}
		f, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func packravenTestForgeJar(t *testing.T) string {
	t.Helper()
	return packravenTestRuntimeJar(t,
		packravenTestEntry{name: "install_profile.json", body: `{"minecraft":"1.20.1","version":"1.20.1-forge-47.4.20"}`},
		packravenTestEntry{name: "version.json", body: `{"id":"1.20.1-forge-47.4.20","inheritsFrom":"1.20.1"}`},
	)
}

func TestInspectPackravenRuntimeVersions(t *testing.T) {
	forge := packravenTestForgeJar(t)
	neo := packravenTestRuntimeJar(t,
		packravenTestEntry{name: "install_profile.json", body: `{"minecraft":"1.21.1","version":"neoforge-21.1.259"}`},
		packravenTestEntry{name: "version.json", body: `{"id":"neoforge-21.1.259","inheritsFrom":"1.21.1"}`},
	)
	// Verify that the Minecraft version comes from metadata, not assumptions
	// based on NeoForge's historical 20.x/21.x numbering scheme.
	neoNew := packravenTestRuntimeJar(t,
		packravenTestEntry{name: "version.json", body: `{"id":"neoforge-26.1.0.2-beta","inheritsFrom":"26.1"}`},
	)
	fabric := packravenTestRuntimeJar(t, packravenTestEntry{
		name: "install.properties",
		body: "fabric-loader-version=0.16.14\ngame-version=1.21.1",
	})
	legacyForge := packravenTestRuntimeJar(t, packravenTestEntry{
		name: "install_profile.json",
		body: `{"install":{"minecraft":"1.12.2"},"versionInfo":{"id":"1.12.2-forge1.12.2-14.23.5.2860","inheritsFrom":"1.12.2"}}`,
	})
	for _, tc := range []struct {
		name, prefix, marker, jarPath, jar, mc, version string
		loader                                         v1.ModLoader
	}{
		{"forge", "", packravenDownloadList, "packraven/forge-1.20.1-47.4.20-installer.jar", forge, "1.20.1", "47.4.20", v1.ModLoader_MOD_LOADER_FORGE},
		{"wrapped forge", "pack/", packravenDownloadList, "packraven/forge-1.20.1-47.4.20-installer.jar", forge, "1.20.1", "47.4.20", v1.ModLoader_MOD_LOADER_FORGE},
		{"legacy forge root installer", "", packravenLegacyDownloadList, "forge-1.12.2-14.23.5.2860-installer.jar", legacyForge, "1.12.2", "14.23.5.2860", v1.ModLoader_MOD_LOADER_FORGE},
		{"neoforge", "", packravenDownloadList, "packraven/neoforge-21.1.259-installer.jar", neo, "1.21.1", "21.1.259", v1.ModLoader_MOD_LOADER_NEOFORGE},
		{"neo new versioning", "", packravenDownloadList, "packraven/neoforge-26.1.0.2-beta-installer.jar", neoNew, "26.1", "26.1.0.2-beta", v1.ModLoader_MOD_LOADER_NEOFORGE},
		{"fabric", "", packravenDownloadList, packravenFabricLauncher, fabric, "1.21.1", "0.16.14", v1.ModLoader_MOD_LOADER_FABRIC},
		{"wrapped legacy fabric", "pack/", packravenLegacyDownloadList, packravenFabricLauncher, fabric, "1.21.1", "0.16.14", v1.ModLoader_MOD_LOADER_FABRIC},
		{"bundled fabric", "", "", packravenFabricLauncher, fabric, "1.21.1", "0.16.14", v1.ModLoader_MOD_LOADER_FABRIC},
		{"bundled forge", "", "", "packraven/forge-1.20.1-47.4.20-installer.jar", forge, "1.20.1", "47.4.20", v1.ModLoader_MOD_LOADER_FORGE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries := []packravenTestEntry{
				{name: tc.prefix + tc.jarPath, body: tc.jar},
				{name: tc.prefix + "run.sh", body: "#!/bin/sh\nexit 1"},
				{name: tc.prefix + "user_jvm_args.txt", body: "-Xmx6G\n"},
				{name: tc.prefix + packravenReadme},
			}
			if tc.marker != "" {
				entries = append(entries, packravenTestEntry{name: tc.prefix + tc.marker, body: packravenTestRow("42", "https://example.com/mod.jar", "mods/mod.jar")})
			}
			archive := writePackravenTestArchive(t, entries...)
			inspection, err := InspectPackArchive(archive)
			if err != nil {
				t.Fatal(err)
			}
			if inspection.Format != PackFormatPackraven || inspection.McVersion != tc.mc ||
				inspection.Loader != tc.loader || inspection.LoaderVersion != tc.version {
				t.Fatalf("unexpected runtime metadata: %+v", inspection)
			}
			wantID := strings.ToLower(strings.TrimPrefix(tc.loader.String(), "MOD_LOADER_")) + "-" + tc.version
			if inspection.LoaderID != wantID {
				t.Fatalf("loader ID %q; want %q", inspection.LoaderID, wantID)
			}
		})
	}
}

func TestInspectPackravenRuntimeRejectsInvalidMetadata(t *testing.T) {
	forgePath := "packraven/forge-1.20.1-47.4.20-installer.jar"
	validForge := packravenTestForgeJar(t)
	fabric := packravenTestRuntimeJar(t, packravenTestEntry{
		name: "install.properties", body: "game-version=1.21.1\nfabric-loader-version=0.16.14",
	})
	for _, tc := range []struct {
		name    string
		entries []packravenTestEntry
	}{
		{"corrupt JAR", []packravenTestEntry{{name: forgePath, body: "not a jar"}}},
		{"missing Minecraft metadata", []packravenTestEntry{{name: forgePath, body: packravenTestRuntimeJar(t, packravenTestEntry{name: "version.json", body: `{"id":"1.20.1-forge-47.4.20"}`})}}},
		{"filename Minecraft mismatch", []packravenTestEntry{{name: "packraven/forge-1.21.1-47.4.20-installer.jar", body: validForge}}},
		{"filename loader mismatch", []packravenTestEntry{{name: "packraven/forge-1.20.1-47.4.21-installer.jar", body: validForge}}},
		{"metadata Minecraft conflict", []packravenTestEntry{{name: forgePath, body: packravenTestRuntimeJar(t, packravenTestEntry{name: "install_profile.json", body: `{"minecraft":"1.20.1"}`}, packravenTestEntry{name: "version.json", body: `{"inheritsFrom":"1.21.1"}`})}}},
		{"malformed JSON", []packravenTestEntry{{name: forgePath, body: packravenTestRuntimeJar(t, packravenTestEntry{name: "install_profile.json", body: "invalid"})}}},
		{"duplicate metadata", []packravenTestEntry{{name: forgePath, body: packravenTestRuntimeJar(t, packravenTestEntry{name: "install_profile.json", body: "{}"}, packravenTestEntry{name: "install_profile.json", body: "{}"})}}},
		{"metadata symlink", []packravenTestEntry{{name: forgePath, body: packravenTestRuntimeJar(t, packravenTestEntry{name: "install_profile.json", body: "target", mode: fs.ModeSymlink | 0777})}}},
		{"metadata oversized", []packravenTestEntry{{name: forgePath, body: packravenTestRuntimeJar(t, packravenTestEntry{name: "install_profile.json", body: strings.Repeat("a", maxPackravenMetadataBytes+1)})}}},
		{"duplicate runtime", []packravenTestEntry{{name: forgePath, body: validForge}, {name: forgePath, body: validForge}}},
		{"conflicting runtime families", []packravenTestEntry{{name: forgePath, body: validForge}, {name: packravenFabricLauncher, body: fabric}}},
		{"unsafe Fabric version", []packravenTestEntry{{name: packravenFabricLauncher, body: packravenTestRuntimeJar(t, packravenTestEntry{name: "install.properties", body: "game-version=1.21.1/../../x\nfabric-loader-version=0.16.14"})}}},
		{"duplicate Fabric property", []packravenTestEntry{{name: packravenFabricLauncher, body: packravenTestRuntimeJar(t, packravenTestEntry{name: "install.properties", body: "game-version=1.21.1\ngame-version=1.21.2\nfabric-loader-version=0.16.14"})}}},
		{"missing Fabric property", []packravenTestEntry{{name: packravenFabricLauncher, body: packravenTestRuntimeJar(t, packravenTestEntry{name: "install.properties", body: "game-version=1.21.1"})}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries := append([]packravenTestEntry{{name: packravenDownloadList}}, tc.entries...)
			if inspection, err := InspectPackArchive(writePackravenTestArchive(t, entries...)); err == nil {
				t.Fatalf("accepted invalid runtime metadata: %+v", inspection)
			}
		})
	}
}

func TestInspectOrdinaryFabricArchiveIsNotPackraven(t *testing.T) {
	archive := writePackravenTestArchive(t,
		packravenTestEntry{name: packravenFabricLauncher, body: "ordinary launcher"},
		packravenTestEntry{name: "run.sh", body: "java -jar fabric-server-launch.jar"},
		packravenTestEntry{name: "user_jvm_args.txt", body: "-Xmx4G"},
	)
	inspection, err := InspectPackArchive(archive)
	if err != nil || inspection.Format != PackFormatServerPack {
		t.Fatalf("generic Fabric archive changed format: %v, %v", inspection, err)
	}
}

func TestInspectPackravenWithoutRuntimeDoesNotGuessVersions(t *testing.T) {
	archive := writePackravenTestArchive(t,
		packravenTestEntry{name: packravenDownloadList},
		packravenTestEntry{name: "run.sh", body: "FORGE_VERSION=47.4.20\n"},
	)
	inspection, err := InspectPackArchive(archive)
	if err != nil || inspection.Format != PackFormatPackraven || inspection.McVersion != "" || inspection.LoaderID != "" {
		t.Fatalf("guessed versions without runtime metadata: %v, %v", inspection, err)
	}
}

func TestInstallPackravenChecksRuntimeBeforeDownloads(t *testing.T) {
	entries := []packravenTestEntry{
		{name: packravenDownloadList, body: packravenTestRow("42", "https://example.com/mod.jar", "mods/mod.jar")},
		{name: "packraven/forge-1.20.1-47.4.21-installer.jar", body: packravenTestForgeJar(t)},
	}
	p := &Provisioner{}
	result, err := p.installPackArchive(context.Background(), nil, nil, writePackravenTestArchive(t, entries...), packInstallOpts{})
	if result != nil || err == nil || errors.Is(err, errNoLaunchTarget) || !strings.Contains(err.Error(), "disagrees") {
		t.Fatalf("expected runtime conflict before download guard, got %v, %v", result, err)
	}
}
