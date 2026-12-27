package provisioner

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/discohaus/discopanel/internal/docker"
	"github.com/discohaus/discopanel/pkg/config"
	"github.com/discohaus/discopanel/pkg/logger"
	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
	"github.com/discohaus/discopanel/pkg/runtimespec"
)

// Opt-in regression fixture: the original, unmodified Better MC 1.20.1 v67
// server ZIP (CurseForge file 10588169). Never vendor the ZIP or its mods.
func bmc4Archive(t *testing.T) (string, *packravenManifest) {
	t.Helper()
	file := os.Getenv("DISCOPANEL_PACKRAVEN_BMC4_ZIP")
	if file == "" {
		t.Skip("set DISCOPANEL_PACKRAVEN_BMC4_ZIP to the original BMC4 v67 server ZIP")
	}
	archive, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	_, err = io.Copy(hash, archive)
	archive.Close()
	if err != nil {
		t.Fatal(err)
	}
	const want = "d176ea34a8c712f8f0aa8a1d7f8acd168b911228f141df1d6fb0c28ebb37e84d"
	if got := hex.EncodeToString(hash.Sum(nil)); got != want {
		t.Fatalf("archive SHA-256: got %s, want %s", got, want)
	}

	inspection, err := InspectPackArchive(file)
	if err != nil {
		t.Fatal(err)
	}
	if inspection.Format != PackFormatPackraven || inspection.McVersion != "1.20.1" ||
		inspection.Loader != v1.ModLoader_MOD_LOADER_FORGE || inspection.LoaderVersion != "47.4.20" ||
		inspection.GraalVM != 21 || inspection.RecommendedRAM != 8192 {
		t.Fatalf("unexpected pack inspection: %+v", inspection)
	}
	if inspection.PackravenGameplay["allow-flight"] != "true" ||
		inspection.PackravenGameplay["difficulty"] != "normal" ||
		inspection.PackravenGameplay["motd"] != "Better MC [FORGE] 1.20.1 v67" ||
		inspection.PackravenJVM != "-XX:-UseBASE64Intrinsics" {
		t.Fatalf("unexpected BMC4 gameplay/JVM advice: %v, %q", inspection.PackravenGameplay, inspection.PackravenJVM)
	}
	reader, err := zip.OpenReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	manifest, err := readPackravenManifest(&reader.Reader)
	if err != nil || manifest == nil {
		t.Fatalf("Packraven manifest: %v", err)
	}
	mods, datapacks := 0, 0
	var bytes int64
	for _, item := range manifest.Files {
		bytes += item.Size
		switch {
		case strings.HasPrefix(item.Path, "mods/"):
			mods++
		case strings.HasPrefix(item.Path, "datapacks/"):
			datapacks++
		}
	}
	if len(manifest.Files) != 320 || mods != 307 || datapacks != 13 || bytes != 1018817592 {
		t.Fatalf("unexpected manifest: %d entries, %d mods, %d datapacks, %d bytes", len(manifest.Files), mods, datapacks, bytes)
	}
	t.Logf("verified original ZIP: Minecraft 1.20.1, Forge 47.4.20, Java 21 GraalVM, %d mods, %d datapacks, %d bytes", mods, datapacks, bytes)
	return file, manifest
}

func TestPackravenBMC4Archive(t *testing.T) {
	bmc4Archive(t)
}

// Reproduces uploaded-archive provisioning and runs the native runtime image.
// Requires a disposable Docker host with 8 GiB available for the container,
// network access to public mod repositories, and explicit EULA acceptance.
// No published ports, no live panel DB, no existing server directory.
func TestPackravenBMC4EndToEnd(t *testing.T) {
	archive, manifest := bmc4Archive(t)
	if os.Getenv("DISCOPANEL_PACKRAVEN_E2E_ACCEPT_EULA") != "true" {
		t.Skip("accept https://aka.ms/MinecraftEULA and set DISCOPANEL_PACKRAVEN_E2E_ACCEPT_EULA=true to run")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	root := t.TempDir()
	data := filepath.Join(root, "server")
	if err := os.Mkdir(data, 0755); err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	const zipName = "bmc4-v67.zip"
	dst, err := os.Create(filepath.Join(data, zipName))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(dst, src)
	closeErr := dst.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("copy test archive: %v / %v", err, closeErr)
	}

	log := logger.New()
	dc, err := docker.NewClient("", log, docker.ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer dc.Close()
	cfg := &config.Config{}
	cfg.Storage.DataDir = root
	cfg.Server.UserAgent = "DiscoPanel/packraven-validation"
	p := New(testStore(t), dc, cfg, nil, log)
	server := &v1.Server{
		Id: "packraven-e2e-" + filepath.Base(filepath.Dir(root)), Name: "BMC4 v67 integration test",
		DataPath: data, ModLoader: v1.ModLoader_MOD_LOADER_AUTO_CURSEFORGE,
		McVersion: "1.20.1", JavaVersion: 21, DockerImage: docker.GraalRuntimeImageTag(21),
		Memory: 8192, Port: 25565, ProxyHostnames: []string{"packraven-e2e.invalid"},
	}
	if err := runtimespec.NormalizeServerMemory(server); err != nil {
		t.Fatal(err)
	}
	eula, zipRef := "true", zipName
	uid, gid := int32(os.Getuid()), int32(os.Getgid())
	disabled := false
	// The operator explicitly opts into this single pack-specific flag.
	// The import does not automatically trust arbitrary JVM arguments.
	jvm, password := "-XX:-UseBASE64Intrinsics", "discopanel-e2e-only"
	props := &v1.ServerProperties{
		Eula: &eula, CfModpackZip: &zipRef, Uid: &uid, Gid: &gid,
		EnableAgent: &disabled, UseAikarFlags: &disabled, JvmOpts: &jvm,
		RconPassword: &password,
	}
	runtimespec.SyncPropertiesMemory(props, server)

	result, err := p.Ensure(ctx, server, props)
	if err != nil {
		t.Fatalf("native provisioning: %v", err)
	}
	if result.Loader != server.ModLoader || result.LoaderVersion != "47.4.20" || result.McVersion != "1.20.1" {
		t.Fatalf("unexpected provision result: %+v", result)
	}
	spec, err := runtimespec.ReadLaunchSpec(data)
	if err != nil || spec == nil || spec.Kind != v1.LaunchKind_LAUNCH_KIND_ARGS_FILE ||
		spec.ArgsFile != "libraries/net/minecraftforge/forge/1.20.1-47.4.20/unix_args.txt" {
		t.Fatalf("expected native Forge args-file launch, got %+v (%v)", spec, err)
	}
	record, err := readPackravenRecord(data)
	if err != nil || len(record) != len(manifest.Files) {
		t.Fatalf("ownership record: %d entries (%v)", len(record), err)
	}
	dataRoot, err := os.OpenRoot(data)
	if err != nil {
		t.Fatal(err)
	}
	defer dataRoot.Close()
	for _, item := range manifest.Files {
		fp := record[item.Path]
		if fp.SHA1 != item.SHA1 || fp.Size != item.Size {
			t.Fatalf("ownership record mismatch: %s", item.Path)
		}
		matches, err := packravenFileMatches(dataRoot, item.Path, fp)
		if err != nil {
			t.Fatal(err)
		}
		if !matches && strings.HasPrefix(item.Path, "mods/") {
			// The normal DiscoPanel client-only sweep may quarantine a mod.
			matches, err = packravenFileMatches(dataRoot, "mods_disabled/"+strings.TrimPrefix(item.Path, "mods/"), fp)
			if err != nil {
				t.Fatal(err)
			}
		}
		if !matches {
			t.Fatalf("downloaded file hash mismatch or absent: %s", item.Path)
		}
	}
	t.Logf("native provisioning verified all %d declared files and generated %s", len(record), spec.ArgsFile)
	if err := runtimespec.WriteAgentSpec(data, &v1.AgentSpec{Version: 1, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	// Match the lifecycle's resolved metadata while preserving the chosen image.
	server.JavaVersion = int32(result.JavaMajor)
	id, err := dc.CreateContainer(ctx, server, props, func(line string) { t.Log(line) })
	if err != nil {
		t.Fatal(err)
	}
	// The runtime supervisor can write root-owned state. After removing
	// the test container, restore ownership of only this temporary bind
	// mount, so testing.T.TempDir can clean up even on a non-root runner.
	image, err := dc.DesiredImage(server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		out, err := exec.CommandContext(cleanup, "docker", "rm", "-f", id).CombinedOutput()
		if err != nil {
			t.Errorf("remove integration container: %v: %s", err, out)
			return
		}
		if os.Getuid() == 0 {
			return
		}
		out, err = exec.CommandContext(cleanup, "docker", "run", "--rm", "--network", "none",
			"--user", "0:0", "--mount", "type=bind,source="+data+",target=/data",
			"--entrypoint", "chown", image, "-hR", fmt.Sprintf("%d:%d", uid, gid), "/data").CombinedOutput()
		if err != nil {
			t.Errorf("restore temporary server directory ownership: %v: %s", err, out)
		}
	})
	t.Cleanup(func() {
		if t.Failed() {
			logCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			out, _ := exec.CommandContext(logCtx, "docker", "logs", "--tail", "80", id).CombinedOutput()
			t.Logf("runtime log tail:\n%s", out)
		}
	})

	if err := dc.StartContainer(ctx, id); err != nil {
		t.Fatal(err)
	}
	waitBMC4Ready(t, ctx, id, data)
	if _, err := dc.StopContainer(ctx, id, 120); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(data, "world", "level.dat")); err != nil {
		t.Fatalf("world not saved: %v", err)
	}
	assertBMC4Stopped(t, ctx, id, data)
	// Verify regular start is idempotent; it must not download or reinstall.
	marker := filepath.Join(data, runtimespec.StateDir, runtimespec.ManifestFileName)
	before, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Ensure(ctx, server, props); err != nil {
		t.Fatalf("second provisioning: %v", err)
	}
	after, err := os.ReadFile(marker)
	if err != nil || string(before) != string(after) {
		t.Fatalf("repeat provisioning rewrote manifest: %v", err)
	}
	t.Log("BMC4 started, saved the world, stopped and passed repeat-provisioning check")
}

func waitBMC4Ready(t *testing.T, ctx context.Context, id, data string) {
	t.Helper()
	ticker := time.NewTicker(5*time.Second)
	defer ticker.Stop()
	for {
		content, _ := os.ReadFile(filepath.Join(data, "logs", "latest.log"))
		if strings.Contains(string(content), "Done (") && strings.Contains(string(content), "For help, type") {
			t.Log("Minecraft reached its ready marker")
			return
		}
		running, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Running}}", id).Output()
		if err != nil || strings.TrimSpace(string(running)) != "true" {
			t.Fatalf("runtime exited before readiness: %s (%v)", running, err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}

func assertBMC4Stopped(t *testing.T, ctx context.Context, id, data string) {
	t.Helper()
	state, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Running}} {{.State.OOMKilled}} {{.State.ExitCode}}", id).Output()
	if err != nil {
		t.Fatal(err)
	}
	if v := strings.TrimSpace(string(state)); v != "false false 0" && v != "false false 143" {
		t.Fatalf("unclean runtime stop: %s", v)
	}
	content, err := os.ReadFile(filepath.Join(data, "logs", "latest.log"))
	if err != nil || !strings.Contains(string(content), "Saving") {
		t.Fatalf("missing graceful save in shutdown log: %v", err)
	}
}
