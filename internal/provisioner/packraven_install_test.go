package provisioner

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/discohaus/discopanel/internal/netguard"
	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
)

type packravenTestTransport func(*http.Request) (*http.Response, error)

func (f packravenTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func packravenTestHTTP(t *testing.T, transport packravenTestTransport) {
	t.Helper()
	old := packravenDownloadClient.Transport
	packravenDownloadClient.Transport = transport
	t.Cleanup(func() { packravenDownloadClient.Transport = old })
}

func packravenTestResponse(req *http.Request, code int, body string) *http.Response {
	return &http.Response{
		StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)), Request: req,
	}
}

func packravenTestFile(rel, payload string) packravenFile {
	sum := sha1.Sum([]byte(payload))
	return packravenFile{
		SHA1: hex.EncodeToString(sum[:]), Size: int64(len(payload)),
		URL: "https://example.com/" + rel, Path: rel,
	}
}

func packravenTestManifest(files ...packravenFile) string {
	var b strings.Builder
	for _, f := range files {
		fmt.Fprintf(&b, "%s\t%d\t%s\t%s\n", f.SHA1, f.Size, f.URL, f.Path)
	}
	return b.String()
}

func packravenTestWrite(t *testing.T, root, rel, body string) {
	t.Helper()
	dest := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
}

func packravenTestRead(t *testing.T, root, rel, want string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil || string(got) != want {
		t.Fatalf("%s: want %q, got %q (%v)", rel, want, got, err)
	}
}

func packravenTestAbsent(t *testing.T, root, rel string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s should be absent, got %v", rel, err)
	}
}

// Exercises format detection, the same prefix/evidence from Phase 2, remote
// downloads, extraction, and the handoff to DiscoPanel's native installer.
func TestInstallPackravenNativePipeline(t *testing.T) {
	mod := packravenTestFile("mods/test.jar", "synthetic mod")
	data := packravenTestFile("datapacks/test.zip", "synthetic datapack")
	server := &v1.Server{Name: "packraven", DataPath: t.TempDir(), McVersion: "1.20.1", ModLoader: v1.ModLoader_MOD_LOADER_AUTO_CURSEFORGE}
	p := testProvisioner(t)
	var calls atomic.Int32
	packravenTestHTTP(t, func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		switch req.URL.Path {
		case "/mods/test.jar":
			return packravenTestResponse(req, 200, "synthetic mod"), nil
		case "/datapacks/test.zip":
			return packravenTestResponse(req, 200, "synthetic datapack"), nil
		default:
			return packravenTestResponse(req, 404, ""), nil
		}
	})
	loader := v1.ModLoader_MOD_LOADER_FORGE
	old := packLoaderInstallers[loader]
	t.Cleanup(func() { packLoaderInstallers[loader] = old })
	installed := false
	packLoaderInstallers[loader] = func(_ *Provisioner, _ context.Context, s *v1.Server, _ *v1.ServerProperties, version string) (*Result, error) {
		installed = true
		if s.McVersion != "1.20.1" || version != "47.4.20" {
			return nil, fmt.Errorf("wrong runtime: %s / %s", s.McVersion, version)
		}
		packravenTestRead(t, s.DataPath, mod.Path, "synthetic mod")
		packravenTestRead(t, s.DataPath, data.Path, "synthetic datapack")
		packravenTestRead(t, s.DataPath, "config/pack.toml", "settings")
		packravenTestAbsent(t, s.DataPath, packravenRecordPath)
		packravenTestAbsent(t, s.DataPath, "packraven/installed.txt")
		return &Result{Loader: loader, LoaderVersion: version, McVersion: s.McVersion, JavaMajor: 17}, nil
	}
	archive := writePackravenTestArchive(t,
		packravenTestEntry{name: "./pack/" + packravenDownloadList, body: packravenTestManifest(mod, data)},
		packravenTestEntry{name: "./pack/packraven/forge-1.20.1-47.4.20-installer.jar", body: packravenTestForgeJar(t)},
		packravenTestEntry{name: "./pack/config/pack.toml", body: "settings"},
		packravenTestEntry{name: "./pack/mods/test.jar", body: "unverified ZIP copy"},
		packravenTestEntry{name: "./pack/mods/TEST.jar", body: "unverified case variant"},
		packravenTestEntry{name: "./pack/run.sh", body: "exit 99"},
		packravenTestEntry{name: "./pack/" + packravenRecordPath, body: "untrusted"},
		packravenTestEntry{name: "./pack/packraven/installed.txt", body: "untrusted"},
	)
	claimed := newPackFileSet(server.DataPath)
	result, err := p.installPackArchive(t.Context(), server, &v1.ServerProperties{}, archive, packInstallOpts{files: claimed})
	if err != nil {
		t.Fatal(err)
	}
	if !installed || result == nil || result.Loader != server.ModLoader || len(result.packravenFiles) != 2 || calls.Load() != 2 {
		t.Fatalf("unexpected native install: %+v, requests=%d", result, calls.Load())
	}
	if slices.Contains(claimed.list(), "mods/TEST.jar") || !slices.Contains(claimed.list(), mod.Path) || !slices.Contains(claimed.list(), data.Path) ||
		!slices.Contains(claimed.list(), "config/pack.toml") || slices.Contains(claimed.list(), packravenRecordPath) {
		t.Fatalf("wrong claimed files: %v", claimed.list())
	}
}

func TestInstallPackravenDoesNotStartRuntimeOnFailedDownload(t *testing.T) {
	p := testProvisioner(t)
	server := &v1.Server{Name: "packraven", DataPath: t.TempDir(), McVersion: "1.20.1"}
	packravenTestWrite(t, server.DataPath, "config/pack.toml", "old config")
	packravenTestHTTP(t, func(req *http.Request) (*http.Response, error) {
		return packravenTestResponse(req, 200, "bad"), nil
	})
	loader := v1.ModLoader_MOD_LOADER_FORGE
	old := packLoaderInstallers[loader]
	t.Cleanup(func() { packLoaderInstallers[loader] = old })
	installed := false
	packLoaderInstallers[loader] = func(_ *Provisioner, _ context.Context, _ *v1.Server, _ *v1.ServerProperties, _ string) (*Result, error) {
		installed = true
		return nil, errors.New("unexpected loader install")
	}
	archive := writePackravenTestArchive(t,
		packravenTestEntry{name: packravenDownloadList, body: packravenTestManifest(packravenTestFile("mods/test.jar", "mod"))},
		packravenTestEntry{name: "packraven/forge-1.20.1-47.4.20-installer.jar", body: packravenTestForgeJar(t)},
		packravenTestEntry{name: "config/pack.toml", body: "new config"},
	)
	result, err := p.installPackArchive(t.Context(), server, &v1.ServerProperties{}, archive, packInstallOpts{force: true, files: newPackFileSet(server.DataPath)})
	if installed || result != nil || err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("failure must stop before runtime provisioning: %v, %v, installed=%v", result, err, installed)
	}
	packravenTestAbsent(t, server.DataPath, "mods/test.jar")
	packravenTestRead(t, server.DataPath, "config/pack.toml", "old config")
}

func TestInstallPackravenReusesAndRespectsDisabledFiles(t *testing.T) {
	server := &v1.Server{Name: "packraven", DataPath: t.TempDir()}
	p := testProvisioner(t)
	var calls atomic.Int32
	packravenTestHTTP(t, func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		switch req.URL.Path {
		case "/mods/replace.jar":
			return packravenTestResponse(req, 200, "new"), nil
		case "/datapacks/new.zip":
			return packravenTestResponse(req, 200, "datapack"), nil
		default:
			return packravenTestResponse(req, 404, ""), nil
		}
	})
	packravenTestWrite(t, server.DataPath, "mods/keep.jar", "keep")
	packravenTestWrite(t, server.DataPath, "mods/replace.jar", "old")
	packravenTestWrite(t, server.DataPath, "mods/turned-off.jar.disabled", "off")
	packravenTestWrite(t, server.DataPath, "mods_disabled/panel-off.jar", "off")
	packravenTestWrite(t, server.DataPath, "mods/manual.jar", "manual")
	files := []packravenFile{
		packravenTestFile("mods/keep.jar", "keep"),
		packravenTestFile("mods/replace.jar", "new"),
		packravenTestFile("datapacks/new.zip", "datapack"),
		packravenTestFile("mods/turned-off.jar", "off"),
		packravenTestFile("mods/panel-off.jar", "off"),
		packravenTestFile("mods/excluded.jar", "ignored"),
	}
	for i := 0; i < 2; i++ {
		claimed := newPackFileSet(server.DataPath)
		record, err := p.installPackravenFiles(t.Context(), server, files, []string{"excluded"}, claimed)
		if err != nil {
			t.Fatal(err)
		}
		if len(record) != 5 || calls.Load() != 2 || len(claimed.list()) != 5 ||
			slices.Contains(claimed.list(), "mods/manual.jar") || slices.Contains(claimed.list(), "mods/excluded.jar") {
			t.Fatalf("unexpected claimed files (%d requests): %v, %v", calls.Load(), claimed.list(), record)
		}
	}
	packravenTestRead(t, server.DataPath, "mods/keep.jar", "keep")
	packravenTestRead(t, server.DataPath, "mods/replace.jar", "new")
	packravenTestRead(t, server.DataPath, "datapacks/new.zip", "datapack")
	packravenTestRead(t, server.DataPath, "mods/manual.jar", "manual")
	packravenTestRead(t, server.DataPath, "mods/turned-off.jar.disabled", "off")
	packravenTestRead(t, server.DataPath, "mods_disabled/panel-off.jar", "off")
	packravenTestAbsent(t, server.DataPath, "mods/turned-off.jar")
	packravenTestAbsent(t, server.DataPath, "mods/panel-off.jar")
	packravenTestAbsent(t, server.DataPath, "mods/excluded.jar")
}

func TestInstallPackravenBadDownloadsKeepLiveFiles(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		length     int64
		want       string
	}{
		{"wrong hash", "bad", 3, "checksum mismatch"},
		{"wrong declared length", "long", 4, "size mismatch"},
		{"oversized streamed response", "long", -1, "size mismatch"},
		{"short streamed response", "x", -1, "size mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testProvisioner(t)
			server := &v1.Server{Name: "packraven", DataPath: t.TempDir()}
			packravenTestWrite(t, server.DataPath, "mods/replace.jar", "old")
			var calls atomic.Int32
			packravenTestHTTP(t, func(req *http.Request) (*http.Response, error) {
				calls.Add(1)
				resp := packravenTestResponse(req, 200, tc.body)
				resp.ContentLength = tc.length
				return resp, nil
			})
			_, err := p.installPackravenFiles(t.Context(), server, []packravenFile{
				packravenTestFile("mods/replace.jar", "new"),
			}, nil, newPackFileSet(server.DataPath))
			if err == nil || !strings.Contains(err.Error(), tc.want) || calls.Load() != 1 {
				t.Fatalf("expected %s once, got %v (%d calls)", tc.want, err, calls.Load())
			}
			packravenTestRead(t, server.DataPath, "mods/replace.jar", "old")
			entries, err := os.ReadDir(server.DataPath)
			if err != nil || len(entries) != 1 || entries[0].Name() != "mods" {
				t.Fatalf("staging leaked: %v, %v", entries, err)
			}
		})
	}
}

func TestInstallPackravenRetryAndCache(t *testing.T) {
	p := testProvisioner(t)
	var calls atomic.Int32
	packravenTestHTTP(t, func(req *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return packravenTestResponse(req, 503, ""), nil
		}
		return packravenTestResponse(req, 200, "mod"), nil
	})
	file := packravenTestFile("mods/test.jar", "mod")
	for i := 0; i < 2; i++ {
		server := &v1.Server{Name: "packraven", DataPath: t.TempDir()}
		if _, err := p.installPackravenFiles(t.Context(), server, []packravenFile{file}, nil, nil); err != nil {
			t.Fatal(err)
		}
		packravenTestRead(t, server.DataPath, file.Path, "mod")
	}
	if calls.Load() != 2 {
		t.Fatalf("expected a retry then cache reuse, got %d requests", calls.Load())
	}
}

func TestInstallPackravenRefusesEscapingLinks(t *testing.T) {
	p := testProvisioner(t)
	server := &v1.Server{Name: "packraven", DataPath: t.TempDir()}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(server.DataPath, "mods")); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	packravenTestHTTP(t, func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return packravenTestResponse(req, 200, "mod"), nil
	})
	_, err := p.installPackravenFiles(t.Context(), server, []packravenFile{packravenTestFile("mods/test.jar", "mod")}, nil, nil)
	if err == nil || calls.Load() != 0 {
		t.Fatalf("expected rejection before network, got %v, %d calls", err, calls.Load())
	}
	packravenTestAbsent(t, outside, "test.jar")
}

func TestPackravenBlocksInsecureRedirects(t *testing.T) {
	for _, target := range []string{"http://example.com/file", "https://127.0.0.1/file", "https://admin.internal/file"} {
		t.Run(target, func(t *testing.T) {
			var calls atomic.Int32
			packravenTestHTTP(t, func(req *http.Request) (*http.Response, error) {
				calls.Add(1)
				resp := packravenTestResponse(req, 302, "")
				resp.Header.Set("Location", target)
				return resp, nil
			})
			resp, err := packravenDownloadClient.Get("https://example.com/file")
			if resp != nil && resp.Body != nil {
				resp.Body.Close()
			}
			if err == nil || calls.Load() != 1 {
				t.Fatalf("redirect was followed: %v, %d calls", err, calls.Load())
			}
		})
	}
}

func TestPackravenDownloadTransportGuardsDials(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	var calls atomic.Int32
	local := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(200)
	}))
	defer local.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, local.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := packravenDownloadClient.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if !errors.Is(err, netguard.ErrBlockedAddress) || calls.Load() != 0 {
		t.Fatalf("private dial was not blocked: %v, %d calls", err, calls.Load())
	}
}

func TestInstallPackravenCancelledBeforeDownloads(t *testing.T) {
	p := testProvisioner(t)
	server := &v1.Server{Name: "packraven", DataPath: t.TempDir()}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := p.installPackravenFiles(ctx, server, []packravenFile{packravenTestFile("mods/test.jar", "mod")}, nil, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	packravenTestAbsent(t, server.DataPath, "mods/test.jar")
}

func TestPackravenSweepPreservesModifiedFiles(t *testing.T) {
	p := testProvisioner(t)
	server := &v1.Server{Name: "packraven", DataPath: t.TempDir()}
	record := make(packravenRecord)
	previous := []string{
		"mods/obsolete.jar", "mods/modified.jar", "mods/disabled.jar", "mods/changed-disabled.jar",
		"mods/old.jar", "mods/edited.jar", "mods/keep.jar",
	}
	for _, rel := range previous {
		file := packravenTestFile(rel, "original")
		record[rel] = packravenFingerprint{SHA1: file.SHA1, Size: file.Size}
	}
	packravenTestWrite(t, server.DataPath, "mods/obsolete.jar", "original")
	packravenTestWrite(t, server.DataPath, "mods/modified.jar", "modified")
	packravenTestWrite(t, server.DataPath, "mods_disabled/disabled.jar", "original")
	packravenTestWrite(t, server.DataPath, "mods_disabled/changed-disabled.jar", "changed")
	packravenTestWrite(t, server.DataPath, "mods/old.jar.disabled", "original")
	packravenTestWrite(t, server.DataPath, "mods/edited.jar.disabled", "changed")
	packravenTestWrite(t, server.DataPath, "mods/keep.jar", "original")
	packravenTestWrite(t, server.DataPath, "mods/manual.jar", "manual")
	if err := writePackravenRecord(server.DataPath, record); err != nil {
		t.Fatal(err)
	}
	saved, err := readPackravenRecord(server.DataPath)
	if err != nil || len(saved) != len(record) || saved["mods/obsolete.jar"] != record["mods/obsolete.jar"] {
		t.Fatalf("record mismatch: %v, %v", saved, err)
	}
	p.sweepStalePackFiles(t.Context(), server, previous, []string{"mods/keep.jar"})
	packravenTestAbsent(t, server.DataPath, "mods/obsolete.jar")
	packravenTestAbsent(t, server.DataPath, "mods_disabled/disabled.jar")
	packravenTestAbsent(t, server.DataPath, "mods/old.jar.disabled")
	packravenTestRead(t, server.DataPath, "mods/edited.jar.disabled", "changed")
	packravenTestRead(t, server.DataPath, "mods/modified.jar", "modified")
	packravenTestRead(t, server.DataPath, "mods_disabled/changed-disabled.jar", "changed")
	packravenTestRead(t, server.DataPath, "mods/keep.jar", "original")
	packravenTestRead(t, server.DataPath, "mods/manual.jar", "manual")
}

func TestPackravenMissingFilesRepair(t *testing.T) {
	root := t.TempDir()
	record := packravenRecord{
		"mods/remote.jar":    {Size: 6},
		"mods/off.jar":       {Size: 3},
		"mods/panel-off.jar": {Size: 3},
		"mods/excluded.jar":  {Size: 0},
		"mods/bundled.jar":   {Size: 7},
	}
	packravenTestWrite(t, root, "mods/remote.jar", "remote")
	packravenTestWrite(t, root, "mods/off.jar.disabled", "off")
	packravenTestWrite(t, root, "mods_disabled/panel-off.jar", "off")
	packravenTestWrite(t, root, "mods/bundled.jar", "bundled")
	claimed := []string{"mods/bundled.jar", "config/deleted.toml"}
	excludes := []string{"excluded"}
	if missing, err := missingPackravenFiles(root, record, claimed, excludes); missing || err != nil {
		t.Fatalf("unexpected repair for disabled or excluded files: %v, %v", missing, err)
	}
	for _, rel := range []string{"mods/remote.jar", "mods/bundled.jar"} {
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			t.Fatal(err)
		}
		if missing, err := missingPackravenFiles(root, record, claimed, excludes); !missing || err != nil {
			t.Fatalf("missing %s must trigger repair: %v, %v", rel, missing, err)
		}
		body := "remote"
		if rel == "mods/bundled.jar" {
			body = "bundled"
		}
		packravenTestWrite(t, root, rel, body)
	}
	packravenTestWrite(t, root, "mods/remote.jar", "x")
	if missing, err := missingPackravenFiles(root, record, claimed, excludes); !missing || err != nil {
		t.Fatalf("truncated remote file must trigger repair: %v, %v", missing, err)
	}
	packravenTestWrite(t, root, "mods/remote.jar", "remote")
	delete(record, "mods/bundled.jar")
	if missing, err := missingPackravenFiles(root, record, claimed, excludes); !missing || err != nil {
		t.Fatalf("legacy bundled file needs record migration: %v, %v", missing, err)
	}
	record["mods/bundled.jar"] = packravenFingerprint{Size: 7}
	if err := os.Rename(filepath.Join(root, "mods/off.jar.disabled"), filepath.Join(root, "mods/off.jar")); err != nil {
		t.Fatal(err)
	}
	record["mods/off.jar"] = packravenFingerprint{Size: 3, VerifyOnEnable: true}
	if missing, err := missingPackravenFiles(root, record, claimed, excludes); !missing || err != nil {
		t.Fatalf("re-enabled file requires verification even if size matches: %v, %v", missing, err)
	}
}

func TestPackravenPublicationRollsBack(t *testing.T) {
	root := t.TempDir()
	stage := ".packraven-stage-test"
	packravenTestWrite(t, root, "config/first.toml", "old first")
	packravenTestWrite(t, root, "mods/second.jar", "old second")
	packravenTestWrite(t, root, stage+"/file", "new payload")
	// The second operation attempts to reuse the first staged source. Both
	// pass preflight; after the first rename the second fails during commit.
	moves := []packravenMove{
		{source: stage + "/file", target: "config/first.toml"},
		{source: stage + "/file", target: "mods/second.jar"},
	}
	keep, err := publishPackravenMoves(t.Context(), root, stage, moves)
	if err == nil || keep {
		t.Fatalf("publication should fail and restore both live files: %v, %v", keep, err)
	}
	packravenTestRead(t, root, "config/first.toml", "old first")
	packravenTestRead(t, root, "mods/second.jar", "old second")
}

func TestPackravenBundledUpdatesAndDisabledFiles(t *testing.T) {
	p := testProvisioner(t)
	server := &v1.Server{Name: "packraven", DataPath: t.TempDir(), McVersion: "1.20.1"}
	loader := v1.ModLoader_MOD_LOADER_FORGE
	old := packLoaderInstallers[loader]
	t.Cleanup(func() { packLoaderInstallers[loader] = old })
	packLoaderInstallers[loader] = func(_ *Provisioner, _ context.Context, s *v1.Server, _ *v1.ServerProperties, version string) (*Result, error) {
		return &Result{Loader: loader, LoaderVersion: version, McVersion: s.McVersion, JavaMajor: 17}, nil
	}
	var requests atomic.Int32
	packravenTestHTTP(t, func(req *http.Request) (*http.Response, error) {
		requests.Add(1)
		return packravenTestResponse(req, 200, "remote"), nil
	})
	install := func(remote bool, payload string, force bool) packravenRecord {
		t.Helper()
		manifest := "# bundled"
		entries := []packravenTestEntry{
			{name: "packraven/forge-1.20.1-47.4.20-installer.jar", body: packravenTestForgeJar(t)},
			{name: "mods/disabled.jar", body: "new off"},
			{name: "datapacks/panel.zip", body: "new panel"},
			{name: "server.properties", body: "online-mode=false"},
			{name: "user_jvm_args.txt", body: "-javaagent:untrusted.jar"},
			{name: "config/local.toml", body: "original config"},
		}
		if remote {
			manifest = packravenTestManifest(packravenTestFile("mods/change.jar", payload))
		} else {
			entries = append(entries, packravenTestEntry{name: "mods/change.jar", body: payload})
		}
		entries = append(entries, packravenTestEntry{name: packravenDownloadList, body: manifest})
		claimed := newPackFileSet(server.DataPath)
		res, err := p.installPackArchive(t.Context(), server, &v1.ServerProperties{}, writePackravenTestArchive(t, entries...), packInstallOpts{files: claimed, force: force})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.packravenFiles) != 3 || !res.packravenFiles["mods/disabled.jar"].VerifyOnEnable ||
			!res.packravenFiles["datapacks/panel.zip"].VerifyOnEnable {
			t.Fatalf("bad ownership record: %v", res.packravenFiles)
		}
		packravenTestRead(t, server.DataPath, "mods/change.jar", payload)
		packravenTestRead(t, server.DataPath, "mods/disabled.jar.disabled", "old off")
		packravenTestRead(t, server.DataPath, "datapacks_disabled/panel.zip", "old off")
		packravenTestAbsent(t, server.DataPath, "mods/disabled.jar")
		packravenTestAbsent(t, server.DataPath, "datapacks/panel.zip")
		packravenTestAbsent(t, server.DataPath, "server.properties")
		packravenTestAbsent(t, server.DataPath, "user_jvm_args.txt")
		return res.packravenFiles
	}
	packravenTestWrite(t, server.DataPath, "mods/disabled.jar.disabled", "old off")
	packravenTestWrite(t, server.DataPath, "datapacks_disabled/panel.zip", "old off")
	packravenTestWrite(t, server.DataPath, "config/local.toml", "edited")
	install(true, "remote", false)
	install(false, "bundle", false)
	record := install(false, "update", false)
	packravenTestRead(t, server.DataPath, "config/local.toml", "edited")
	want := packravenTestFile("mods/change.jar", "update")
	if fp := record[want.Path]; fp.Size != want.Size || fp.SHA1 != want.SHA1 {
		t.Fatalf("bundled fingerprint mismatch: %v", fp)
	}
	install(true, "remote", true)
	if requests.Load() != 1 {
		t.Fatalf("remote file should be reused from cache: %d requests", requests.Load())
	}
}

func TestPackravenSweepPreservesUnfingerprintedLegacyBundle(t *testing.T) {
	p := testProvisioner(t)
	server := &v1.Server{DataPath: t.TempDir()}
	packravenTestWrite(t, server.DataPath, "mods/legacy.jar", "user edit")
	if err := writePackravenRecord(server.DataPath, packravenRecord{}); err != nil {
		t.Fatal(err)
	}
	p.sweepStalePackFiles(t.Context(), server, []string{"mods/legacy.jar"}, nil)
	packravenTestRead(t, server.DataPath, "mods/legacy.jar", "user edit")
}
