package provisioner

import (
	"archive/zip"
	"context"
	"crypto/sha1"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/discohaus/discopanel/pkg/minecraft"
	optionsv1 "github.com/discohaus/discopanel/pkg/proto/discopanel/options/v1"
	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
	"github.com/discohaus/discopanel/pkg/runtimespec"
	"google.golang.org/protobuf/proto"
)

func packravenFixture(t *testing.T, entries map[string]string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "pack.zip")
	writeTestJar(t, name, entries)
	return name
}

func fixtureRuntime(t *testing.T, family string) (string, string) {
	t.Helper()
	name := "packraven/forge-1.20.1-47.4.20-installer.jar"
	entries := map[string]string{"install_profile.json": `{"minecraft":"1.20.1","version":"1.20.1-forge-47.4.20"}`}
	switch family {
	case "neoforge":
		name = "packraven/neoforge-21.1.20-installer.jar"
		entries = map[string]string{"version.json": `{"inheritsFrom":"1.21.1","id":"neoforge-21.1.20"}`}
	case "fabric":
		name = packravenFabricLauncher
		entries = map[string]string{"install.properties": "game-version=1.20.1\nfabric-loader-version=0.16.1"}
	}
	data, err := os.ReadFile(packravenFixture(t, entries))
	if err != nil {
		t.Fatal(err)
	}
	return name, string(data)
}

func TestPackravenInspection(t *testing.T) {
	for _, tc := range []struct{ family, manifest, prefix, mc, version string }{
		{"forge", packravenDownloadList, "", "1.20.1", "47.4.20"},
		{"neoforge", packravenLegacyDownloadList, "wrapper/", "1.21.1", "21.1.20"},
		{"fabric", packravenDownloadList, "root/", "1.20.1", "0.16.1"},
		{"fabric", "", "", "1.20.1", "0.16.1"},
		{"forge", "", "", "1.20.1", "47.4.20"},
	} {
		t.Run(tc.family+tc.manifest, func(t *testing.T) {
			name, jar := fixtureRuntime(t, tc.family)
			entries := map[string]string{tc.prefix + name: jar, tc.prefix + "mods/bundled.jar": "mod", tc.prefix + "run.sh": "GRAALVM=\"21\"", tc.prefix + "user_jvm_args.txt": "-Xmx6G", tc.prefix + packravenReadme: "readme"}
			if tc.manifest != "" {
				entries[tc.prefix+tc.manifest] = ""
			}
			insp, err := InspectPackArchive(packravenFixture(t, entries))
			if err != nil || insp.Format != PackFormatPackraven || insp.McVersion != tc.mc || insp.LoaderVersion != tc.version || !strings.HasPrefix(insp.LoaderID, tc.family+"-") {
				t.Fatalf("inspection: %+v, %v", insp, err)
			}
		})
	}
	insp, err := InspectPackArchive(packravenFixture(t, map[string]string{"mods/test.jar": "mod", "downloads.txt": "text"}))
	if err != nil || insp.Format == PackFormatPackraven {
		t.Fatalf("generic ZIP: %+v, %v", insp, err)
	}
}

func TestPackravenInvalid(t *testing.T) {
	line := strings.Repeat("a", 40) + "\t3\thttps://example.org/test.jar\tmods/test.jar"
	for _, bad := range []string{
		"bad", line + "\n" + line, line + "\n" + line + "/child.jar",
		strings.Replace(line, "\t3\t", "\t-1\t", 1),
		strings.Replace(line, "\t3\t", "\t99999999999\t", 1),
		strings.Replace(line, "mods/", "mods/../", 1),
		strings.Replace(line, "https://", "http://", 1),
		strings.Replace(line, "example.org", "127.0.0.1", 1),
		strings.Replace(line, "example.org", "[::1]", 1),
		strings.Replace(line, "example.org", "192.168.1.1", 1),
		strings.Replace(line, "example.org", "100.64.0.1", 1),
	} {
		if _, err := parsePackravenManifest([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if entries, err := parsePackravenManifest([]byte("\xef\xbb\xbf# comment\r\n" + line + "\r\n")); err != nil || len(entries) != 1 {
		t.Fatalf("manifest: %+v, %v", entries, err)
	}
	name, jar := fixtureRuntime(t, "forge")
	for _, path := range []string{"../evil", "/root", "C:/data", "foo\\bar", "mods/test.jar", "MODS/Test.jar", "mods/test.jar/child", "config/../unsafe"} {
		if _, err := InspectPackArchive(packravenFixture(t, map[string]string{name: jar, packravenDownloadList: line, path: "x"})); err == nil {
			t.Errorf("accepted %q", path)
		}
	}
	header := &zip.FileHeader{Name: "config/link"}
	header.SetMode(os.ModeSymlink | 0777)
	reader, err := zip.OpenReader(packravenFixture(t, map[string]string{name: jar, packravenDownloadList: ""}))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	reader.File = append(reader.File, &zip.File{FileHeader: *header})
	if _, err := inspectPackraven(&reader.Reader); err == nil {
		t.Fatal("accepted symlink")
	}
	if err := packravenClient.CheckRedirect(&http.Request{URL: mustPackURL(t, "https://10.0.0.1/a")}, nil); err == nil {
		t.Fatal("allowed private redirect")
	}
}

func mustPackURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

type packravenTransport func(*http.Request) (*http.Response, error)

func (fn packravenTransport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestPackravenDownloadIntegrity(t *testing.T) {
	p := testProvisioner(t)
	s := &v1.Server{DataPath: t.TempDir()}
	dest := filepath.Join(s.DataPath, "test.jar")
	file := packravenFile{Path: "mods/test.jar", URL: "https://example.org/file", SHA1: fmt.Sprintf("%x", sha1.Sum([]byte("abc"))), Size: 3}
	client := packravenClient
	t.Cleanup(func() { packravenClient = client })
	for _, body := range []string{"abcd", "ab", "xyz", "abc"} {
		packravenClient = &http.Client{Transport: packravenTransport(func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
		})}
		err := p.downloadPackraven(t.Context(), s, file, dest)
		if body == "abc" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil || fileExists(dest) {
			t.Fatalf("published invalid %q", body)
		}
	}
	file.Size++
	if err := p.downloadPackraven(t.Context(), s, file, dest); err == nil {
		t.Fatal("accepted invalid cached size")
	}
}

func TestPackravenProvisionAndRepair(t *testing.T) {
	p := testProvisioner(t)
	p = New(testStore(t), nil, p.cfg, nil, p.log)
	p.cfg.Storage.BackupDir = t.TempDir()
	s := &v1.Server{Id: "test", DataPath: t.TempDir(), Status: v1.ServerStatus_SERVER_STATUS_STOPPED, ModLoader: v1.ModLoader_MOD_LOADER_AUTO_CURSEFORGE, McVersion: "1.20.1"}
	if err := p.store.CreateServer(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	cfg := &v1.ServerProperties{Eula: proto.String("true"), CfModpackZip: proto.String("pack.zip"), CfExcludeMods: proto.String("excluded.jar")}
	if err := runtimespec.SaveDoctor(s.DataPath, &v1.DoctorState{Version: 1, Excludes: []string{"held.jar"}}); err != nil {
		t.Fatal(err)
	}
	loader := v1.ModLoader_MOD_LOADER_FORGE
	native := packLoaderInstallers[loader]
	t.Cleanup(func() { packLoaderInstallers[loader] = native })
	packLoaderInstallers[loader] = func(p *Provisioner, ctx context.Context, server *v1.Server, cfg *v1.ServerProperties, version string) (*Result, error) {
		if version != "47.4.20" {
			t.Fatalf("unexpected version %s", version)
		}
		writeTestFile(t, server.DataPath, "server.jar", "native")
		if err := runtimespec.WriteLaunchSpec(server.DataPath, jarLaunch("server.jar")); err != nil {
			return nil, err
		}
		return &Result{Loader: loader, LoaderVersion: version, McVersion: server.McVersion, JavaMajor: 17}, nil
	}
	name, jar := fixtureRuntime(t, "forge")
	entries := map[string]string{
		name: jar, packravenDownloadList: "",
		"mods/a.jar": "original", "mods/b.jar": "b", "mods/c.jar": "c",
		"mods/disabled.jar": "disabled", "mods/held.jar": "held", "mods/excluded.jar": "excluded",
		"config/options.txt": "config", "server.properties": "rcon.password=unsafe",
		"ops.json": "unsafe", "world/level.dat": "unsafe", ".discopanel/agent.json": "unsafe",
		"run.sh": "GRAALVM=\"21\"", "user_jvm_args.txt": "-Xmx6G\n-javaagent:unsafe.jar\n-XX:-UseBASE64Intrinsics",
	}
	archive := filepath.Join(s.DataPath, "pack.zip")
	writeTestJar(t, archive, entries)
	ensure := func() *Result {
		t.Helper()
		result, err := p.Ensure(t.Context(), s, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	check := func(rel, want string) {
		t.Helper()
		got, err := os.ReadFile(filepath.Join(s.DataPath, rel))
		if err != nil || string(got) != want {
			t.Fatalf("%s: got %q, %v", rel, got, err)
		}
	}
	result := ensure()
	if result.Packraven == nil || result.Loader != s.ModLoader || result.Modpack.Source != optionsv1.PackSource_PACK_SOURCE_ZIP {
		t.Fatal("missing format or provider")
	}
	for _, rel := range []string{name, "run.sh", "user_jvm_args.txt", "world/level.dat", ".discopanel/agent.json", "ops.json"} {
		if fileExists(filepath.Join(s.DataPath, rel)) {
			t.Fatalf("imported %s", rel)
		}
	}
	writeTestFile(t, s.DataPath, "mods/a.jar", "edited")
	cfg.ForceProvision = proto.Bool(true)
	ensure()
	check("mods/a.jar", "edited")
	cfg.PackravenOverwriteMods = proto.Bool(true)
	ensure()
	check("mods/a.jar", "original")
	cfg.PackravenEditorMode = proto.Bool(true)
	writeTestFile(t, s.DataPath, "mods/a.jar", "edited")
	if err := os.Remove(filepath.Join(s.DataPath, "mods/b.jar")); err != nil {
		t.Fatal(err)
	}
	// The Mods tab moves the jar and persists the toggle separately.
	if err := minecraft.DisableModJar(filepath.Join(s.DataPath, "mods"), "disabled.jar"); err != nil {
		t.Fatal(err)
	}
	if err := p.store.SaveModChoice(t.Context(), &v1.Mod{Id: "toggle", ServerId: s.Id, FileName: "disabled.jar", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(s.DataPath, "mods/c.jar"), filepath.Join(s.DataPath, "mods/c.jar.disabled")); err != nil {
		t.Fatal(err)
	}
	entries["mods/new.jar"] = "new"
	writeTestJar(t, archive, entries)
	backupDir := p.cfg.Storage.BackupDir
	p.cfg.Storage.BackupDir = filepath.Join(s.DataPath, "pack.zip")
	if _, err := p.Ensure(t.Context(), s, cfg); err == nil || fileExists(filepath.Join(s.DataPath, "mods/new.jar")) {
		t.Fatal("backup failure must stop the update")
	}
	p.cfg.Storage.BackupDir = backupDir
	ensure()
	check("mods/a.jar", "edited")
	check("mods/new.jar", "new")
	for _, rel := range []string{"mods/b.jar", "mods/c.jar", "mods/disabled.jar"} {
		if fileExists(filepath.Join(s.DataPath, rel)) {
			t.Fatalf("restored %s in editor mode", rel)
		}
	}
	cfg.ForceProvision = nil
	ensure()
	if err := p.RepairModpack(t.Context(), s, cfg); !errors.Is(err, ErrRepairUnavailable) {
		t.Fatalf("editor repair: %v", err)
	}
	cfg.PackravenEditorMode = proto.Bool(false)
	s.Status = v1.ServerStatus_SERVER_STATUS_RUNNING
	if err := p.RepairModpack(t.Context(), s, cfg); !errors.Is(err, ErrRepairUnavailable) {
		t.Fatalf("running repair: %v", err)
	}
	s.Status = v1.ServerStatus_SERVER_STATUS_STOPPED
	writeTestFile(t, s.DataPath, "mods/extra.jar", "user")
	writeTestFile(t, s.DataPath, "config/options.txt", "damaged")
	writeTestJar(t, archive, map[string]string{"different": "latest"})
	if err := p.RepairModpack(t.Context(), s, cfg); err != nil {
		t.Fatal(err)
	}
	check("mods/a.jar", "original")
	check("mods/b.jar", "b")
	check("mods/c.jar", "c")
	check("mods/disabled.jar", "disabled")
	for _, rel := range []string{"mods_disabled/disabled.jar", "mods/c.jar.disabled", "mods/held.jar", "mods/excluded.jar"} {
		if fileExists(filepath.Join(s.DataPath, rel)) {
			t.Fatalf("unexpected file after repair: %s", rel)
		}
	}
	choice, err := p.store.GetMod(t.Context(), "toggle")
	if err != nil || !choice.Enabled {
		t.Fatalf("repair did not reset the saved toggle: %v, %v", choice, err)
	}
	ensure()
	check("mods/disabled.jar", "disabled")
	check("config/options.txt", "config")
	check("mods_disabled/extra.jar", "user")
	backups, err := filepath.Glob(filepath.Join(p.cfg.Storage.BackupDir, "*", "pre-modpack-update_*.zip"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("backups: %v, %v", backups, err)
	}
	backup, err := zip.OpenReader(backups[0])
	if err != nil {
		t.Fatal(err)
	}
	defer backup.Close()
	original, err := backup.Open("mods/a.jar")
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	data, err := io.ReadAll(original)
	if err != nil || string(data) != "edited" {
		t.Fatalf("backup did not precede update: %q %v", data, err)
	}

	// A saved opt-out still permits updates when the backup directory is unavailable.
	cfg.PackravenBackupUpdate = proto.Bool(false)
	cfg.ForceProvision = proto.Bool(true)
	p.cfg.Storage.BackupDir = filepath.Join(s.DataPath, "pack.zip")
	entries["mods/another.jar"] = "new version"
	writeTestJar(t, archive, entries)
	ensure()
	check("mods/another.jar", "new version")
}

func TestPackravenCatalogRetry(t *testing.T) {
	for _, source := range []optionsv1.PackSource{optionsv1.PackSource_PACK_SOURCE_CURSEFORGE, optionsv1.PackSource_PACK_SOURCE_MODRINTH} {
		t.Run(source.String(), func(t *testing.T) {
			p := testProvisioner(t)
			p = New(nil, nil, p.cfg, nil, p.log)
			server := &v1.Server{Id: "catalog", DataPath: t.TempDir(), McVersion: "1.20.1", ModLoader: v1.ModLoader_MOD_LOADER_AUTO_CURSEFORGE}
			cfg := &v1.ServerProperties{Eula: proto.String("true"), PackravenEditorMode: proto.Bool(true), CfSlug: proto.String("test"), CfFileId: proto.String("1")}
			if source == optionsv1.PackSource_PACK_SOURCE_MODRINTH {
				server.ModLoader = v1.ModLoader_MOD_LOADER_MODRINTH
				cfg.ModrinthModpack = proto.String("test")
				cfg.ModrinthVersion = proto.String("1")
			}
			name, jar := fixtureRuntime(t, "fabric")
			manifest := fmt.Sprintf("%x\t3\thttps://example.org/external.jar\tmods/external.jar", sha1.Sum([]byte("abc")))
			archive := packravenFixture(t, map[string]string{name: jar, packravenDownloadList: manifest, "mods/bundled.jar": "bundled"})
			resolver := packPayloadResolvers[source]
			loader := v1.ModLoader_MOD_LOADER_FABRIC
			native := packLoaderInstallers[loader]
			client := packravenClient
			t.Cleanup(func() {
				packPayloadResolvers[source] = resolver
				packLoaderInstallers[loader] = native
				packravenClient = client
			})
			packPayloadResolvers[source] = func(*Provisioner, context.Context, *v1.Server, *v1.ServerProperties, *desiredModpack) ([]packPayload, error) {
				return []packPayload{
					{label: "server", fetch: func(context.Context) (string, error) { return archive, nil }},
					{label: "client", fetch: func(context.Context) (string, error) { t.Fatal("unexpected client fallback"); return "", nil }},
				}, nil
			}
			packLoaderInstallers[loader] = func(_ *Provisioner, _ context.Context, s *v1.Server, _ *v1.ServerProperties, version string) (*Result, error) {
				if version != "0.16.1" {
					t.Fatal("wrong Fabric version")
				}
				writeTestFile(t, s.DataPath, "server.jar", "native")
				return &Result{Loader: loader, LoaderVersion: version, McVersion: s.McVersion, JavaMajor: 17}, runtimespec.WriteLaunchSpec(s.DataPath, jarLaunch("server.jar"))
			}
			body := "bad"
			packravenClient = &http.Client{Transport: packravenTransport(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})}
			if _, err := p.Ensure(t.Context(), server, cfg); err == nil || fileExists(filepath.Join(server.DataPath, "mods/bundled.jar")) || fileExists(runtimespec.ManifestPath(server.DataPath)) {
				t.Fatal("interrupted provision published files or marked the pack installed")
			}
			body = "abc"
			result, err := p.Ensure(t.Context(), server, cfg)
			if err != nil || result.Modpack.Source != source || result.Loader != server.ModLoader || !fileExists(filepath.Join(server.DataPath, "mods/external.jar")) || !fileExists(filepath.Join(server.DataPath, "mods/bundled.jar")) {
				t.Fatalf("catalog retry: %+v, %v", result, err)
			}
			if err := os.Remove(filepath.Join(server.DataPath, "mods/external.jar")); err != nil {
				t.Fatal(err)
			}
			cfg.ForceProvision = proto.Bool(true)
			if _, err := p.Ensure(t.Context(), server, cfg); err != nil || fileExists(filepath.Join(server.DataPath, "mods/external.jar")) {
				t.Fatalf("editor mode restored a deleted download: %v", err)
			}
		})
	}
}

func TestPackravenSettingsPersistPerServer(t *testing.T) {
	store := testStore(t)
	ctx := t.Context()
	server := &v1.Server{Id: "pack", Name: "pack", DataPath: t.TempDir(), Memory: 8192}
	if err := store.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.GetServerProperties(ctx, server.Id)
	if err != nil {
		t.Fatal(err)
	}
	cfg.PackravenEditorMode = proto.Bool(true)
	cfg.PackravenRespectParameters = proto.Bool(false)
	cfg.PackravenBackupUpdate = proto.Bool(true)
	cfg.PackravenOverwriteMods = proto.Bool(true)
	if err := store.UpdateServerProperties(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if err := store.SyncServerPropertiesWithServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	saved, err := store.GetServerProperties(ctx, server.Id)
	if err != nil || !saved.GetPackravenEditorMode() || saved.PackravenRespectParameters == nil || saved.GetPackravenRespectParameters() || !saved.GetPackravenBackupUpdate() || !saved.GetPackravenOverwriteMods() {
		t.Fatalf("saved properties: %v %v", saved, err)
	}
	if store.CreateDefaultServerProperties("other").GetPackravenEditorMode() {
		t.Fatal("editor mode leaked into other servers")
	}
}

func TestPackravenRuntimeSettings(t *testing.T) {
	state := &v1.PackravenState{GraalMajor: 21, HeapMb: 6144, InitialHeapMb: 2048, JvmFlags: []string{"-XX:-UseBASE64Intrinsics", "-javaagent:bad.jar"}}
	for _, params := range []bool{true, false} {
		server := &v1.Server{Memory: 8192, MemoryMax: 4096, MemoryMin: 1024, JavaVersion: 17, DockerOverrides: &v1.DockerOverrides{MemoryLimit: 4096}}
		cfg := &v1.ServerProperties{PackravenRespectParameters: proto.Bool(params), InitMemory: proto.String("1024M"), MaxMemory: proto.String("4096M")}
		ApplyPackravenRuntime(server, cfg, state)
		if (server.DockerImage == "java21-graal") != params || (cfg.GetJvmXxOpts() == "-XX:-UseBASE64Intrinsics") != params {
			t.Fatalf("params=%v: %v, %v", params, server, cfg)
		}
		if server.Memory != 8192 || server.MemoryMin != 1024 || server.MemoryMax != 4096 || cfg.GetInitMemory() != "1024M" || cfg.GetMaxMemory() != "4096M" {
			t.Fatalf("Packraven changed the configured memory: %v, %v", server, cfg)
		}
	}
}

func TestPackravenBMC4(t *testing.T) {
	archive := os.Getenv("PACKRAVEN_BMC4_ZIP")
	if archive == "" {
		t.Skip("set PACKRAVEN_BMC4_ZIP to the BMC4 v67 server archive")
	}
	insp, err := InspectPackArchive(archive)
	if err != nil || insp.Format != PackFormatPackraven || insp.LoaderVersion != "47.4.20" || insp.McVersion != "1.20.1" {
		t.Fatalf("BMC4: %+v, %v", insp, err)
	}
	reader, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	pack, err := inspectPackraven(&reader.Reader)
	if err != nil {
		t.Fatal(err)
	}
	state, err := packravenAdvice(&reader.Reader, pack.Prefix)
	if err != nil || state.GraalMajor != 21 || len(pack.Files) == 0 {
		t.Fatalf("advice: %v, %v", state, err)
	}
	t.Logf("BMC4 v67: %d external files, %d ZIP entries", len(pack.Files), len(reader.File))
	if os.Getenv("PACKRAVEN_BMC4_DOWNLOAD") != "1" {
		return
	}
	p := testProvisioner(t)
	server := &v1.Server{Id: "bmc4", DataPath: t.TempDir(), ModLoader: v1.ModLoader_MOD_LOADER_AUTO_CURSEFORGE}
	if err := os.MkdirAll(filepath.Join(server.DataPath, runtimespec.StateDir), 0755); err != nil {
		t.Fatal(err)
	}
	opts := packInstallOpts{files: newPackFileSet(server.DataPath)}
	root, err := os.OpenRoot(server.DataPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := p.applyPackravenFiles(t.Context(), server, &v1.ServerProperties{}, reader, pack, root, state, opts); err != nil {
		t.Fatal(err)
	}
	for _, file := range pack.Files {
		if !verifyChecksum(filepath.Join(server.DataPath, file.Path), &checksum{algo: "sha1", value: file.SHA1}) {
			t.Errorf("missing or corrupt %s", file.Path)
		}
	}
	t.Logf("verified %d managed files", len(opts.files.list()))
}
