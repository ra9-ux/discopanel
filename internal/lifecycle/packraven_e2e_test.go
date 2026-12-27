package lifecycle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/discohaus/discopanel/internal/command"
	storage "github.com/discohaus/discopanel/internal/db"
	"github.com/discohaus/discopanel/internal/docker"
	"github.com/discohaus/discopanel/internal/metrics"
	"github.com/discohaus/discopanel/internal/provisioner"
	"github.com/discohaus/discopanel/internal/proxy"
	"github.com/discohaus/discopanel/pkg/config"
	"github.com/discohaus/discopanel/pkg/logger"
	"github.com/discohaus/discopanel/pkg/mcproto"
	"github.com/discohaus/discopanel/pkg/minecraft"
	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
	"github.com/discohaus/discopanel/pkg/runtimespec"
)

// Opt-in Docker integration, using a disposable host only. The original pack,
// database, worlds and listener are isolated from existing servers. No Minecraft
// account is used: the wire client stops at the online-mode encryption challenge.
func TestPackravenLifecycleEndToEnd(t *testing.T) {
	archive := os.Getenv("DISCOPANEL_PACKRAVEN_BMC4_ZIP")
	if archive == "" || os.Getenv("DISCOPANEL_PACKRAVEN_E2E_ACCEPT_EULA") != "true" {
		t.Skip("set DISCOPANEL_PACKRAVEN_BMC4_ZIP and explicitly accept https://aka.ms/MinecraftEULA for this disposable test")
	}
	src, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, src); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", hash.Sum(nil)); got != "d176ea34a8c712f8f0aa8a1d7f8acd168b911228f141df1d6fb0c28ebb37e84d" {
		t.Fatalf("unexpected original BMC4 archive hash %s", got)
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	root := t.TempDir()
	cfg := &config.Config{}
	cfg.Database.Path = filepath.Join(root, "lifecycle.db")
	cfg.Database.AutoMigrate = true
	cfg.Storage.DataDir = root
	cfg.Server.UserAgent = "DiscoPanel/packraven-lifecycle-validation"
	// No live panel is running in this test. Still load the default agent,
	// with a deliberately isolated local endpoint.
	cfg.Docker.AgentURL = "http://127.0.0.1:1"
	cfg.Proxy.Enabled = true
	portProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := portProbe.Addr().(*net.TCPAddr).Port
	portProbe.Close()
	cfg.Proxy.ListenPort = port
	cfg.Proxy.PortRangeMin = port
	log := logger.New()
	store, err := storage.NewSQLiteStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	dc, err := docker.NewClient("", log, docker.ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dc.Close() })
	const listener = "packraven-test-listener"
	if err := store.CreateProxyListener(ctx, &v1.ProxyListener{Id: listener, Name: "Integration", Port: int32(port), Enabled: true, IsDefault: true}); err != nil {
		t.Fatal(err)
	}
	uid, gid := int32(os.Getuid()), int32(os.Getgid())
	const packHost, vanillaHost = "bmc4.packraven.invalid", "vanilla.packraven.invalid"
	// Forge 47.4.20 uses network protocol version 3.
	const forgeHost = packHost + "\x00FML3\x00"
	const packMOTD, vanillaMOTD = "Packraven BMC4 lifecycle", "Vanilla lifecycle"
	image := docker.GraalRuntimeImageTag(21)
	idSuffix := filepath.Base(filepath.Dir(root))
	makeServer := func(id, host, motd string, pack bool) *v1.Server {
		t.Helper()
		s := &v1.Server{
			Id: id + "-" + idSuffix, Name: id, DataPath: filepath.Join(root, id),
			ModLoader: v1.ModLoader_MOD_LOADER_VANILLA, McVersion: "1.20.1",
			Status: v1.ServerStatus_SERVER_STATUS_STOPPED, Port: 25565, MaxPlayers: 20,
			JavaVersion: 21, DockerImage: image, Memory: 2048,
			ProxyHostnames: []string{host}, ProxyListenerId: listener,
		}
		if pack {
			s.ModLoader = v1.ModLoader_MOD_LOADER_AUTO_CURSEFORGE
			s.Memory = 8192
			s.MemoryMin, s.MemoryMax = 4096, 6144
		}
		if err := runtimespec.NormalizeServerMemory(s); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(s.DataPath, 0755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanupCtx, done := context.WithTimeout(context.Background(), time.Minute)
			defer done()
			name := "discopanel-server-" + s.Id
			if t.Failed() {
				out, _ := exec.CommandContext(cleanupCtx, "docker", "logs", "--tail", "80", name).CombinedOutput()
				t.Logf("%s log tail:\n%s", name, out)
			}
			out, err := exec.CommandContext(cleanupCtx, "docker", "rm", "-f", name).CombinedOutput()
			if err != nil && !strings.Contains(string(out), "No such container") {
				t.Errorf("remove integration container: %v: %s", err, out)
			}
			if os.Getuid() != 0 && err == nil {
				// Restore supervisor-owned files before TempDir cleanup.
				cleanupImage, imageErr := dc.DesiredImage(s)
				if imageErr != nil {
					t.Errorf("resolve cleanup image: %v", imageErr)
					return
				}
				out, err := exec.CommandContext(cleanupCtx, "docker", "run", "--rm", "--network", "none",
					"--user", "0:0", "--mount", "type=bind,source="+s.DataPath+",target=/data",
					"--entrypoint", "chown", cleanupImage, "-hR", fmt.Sprintf("%d:%d", uid, gid), "/data").CombinedOutput()
				if err != nil {
					t.Errorf("restore temporary runtime ownership: %v: %s", err, out)
				}
			}
		})
		if err := store.CreateServer(ctx, s); err != nil {
			t.Fatal(err)
		}
		props, err := store.GetServerProperties(ctx, s.Id)
		if err != nil {
			t.Fatal(err)
		}
		eula, enabled, disabled, zero := "true", true, false, int32(0)
		props.Eula, props.OnlineMode, props.Motd = &eula, &enabled, &motd
		props.Uid, props.Gid = &uid, &gid
		props.EnableProxyProtocol = &disabled
		if !pack {
			props.EnableAgent, props.UseAikarFlags = &disabled, &disabled
		} else if !props.GetEnableAgent() || !props.GetUseAikarFlags() {
			t.Fatal("Packraven lifecycle test must exercise the default enabled agent and Aikar flags")
		}
		props.EnableAutopause, props.EnableAutostop = &disabled, &disabled
		props.EnableOfflineStatus, props.EnableWakeOnConnect = &enabled, &enabled
		props.StopServerAnnounceDelay = &zero
		if pack {
			zipRef := "bmc4-v67.zip"
			insp, err := provisioner.InspectPackArchive(archive)
			if err != nil {
				t.Fatal(err)
			}
			jvm := provisioner.PackravenInitialJVMOptions(insp.PackravenJVM, int(s.JavaVersion), props.GetJvmOpts())
			props.CfModpackZip, props.JvmOpts = &zipRef, &jvm
			dst, err := os.Create(filepath.Join(s.DataPath, zipRef))
			if err != nil {
				t.Fatal(err)
			}
			_, copyErr := io.Copy(dst, src)
			closeErr := dst.Close()
			if copyErr != nil || closeErr != nil {
				t.Fatalf("copy archive: %v / %v", copyErr, closeErr)
			}
		}
		if err := store.UpdateServerProperties(ctx, props); err != nil {
			t.Fatal(err)
		}
		return s
	}
	pack := makeServer("packraven-lifecycle-bmc4", packHost, packMOTD, true)
	vanilla := makeServer("packraven-lifecycle-vanilla", vanillaHost, vanillaMOTD, false)
	pm, err := proxy.NewManager(store, dc, cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pm.Stop() })
	rec := metrics.NewRecorder(store, log)
	manager := NewManager(store, dc, provisioner.New(store, dc, cfg, rec, log), command.NewSender(store, dc, cfg), pm, nil, cfg, rec, log)
	pm.SetServerGate(manager)
	if err := pm.Start(); err != nil {
		t.Fatal(err)
	}
	if err := pm.BindError(port); err != nil {
		t.Fatal(err)
	}
	cc := metrics.DefaultConfig()
	cc.StatsInterval, cc.SLPInterval = 2*time.Second, 2*time.Second
	cc.HealthStartupGrace = 6*time.Minute
	collector := metrics.NewCollector(store, dc, cfg, nil, log, cc)
	dc.SetHealthChecker(collector)
	manager.SetPlayerCounter(collector)
	if err := collector.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(collector.Stop)

	get := func(id string) *v1.Server {
		t.Helper()
		s, err := store.GetServer(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	// Mirror the main command's status reconciliation after observing actual
	// Docker health and fresh SLP data. Do not invent a ready state.
	ready := func(s *v1.Server) *v1.Server {
		t.Helper()
		deadline := time.Now().Add(7*time.Minute)
		for time.Now().Before(deadline) && ctx.Err() == nil {
			current := get(s.Id)
			if current.Status == v1.ServerStatus_SERVER_STATUS_ERROR {
				t.Fatalf("%s lifecycle entered error", s.Name)
			}
			if current.ContainerId != "" && !manager.Busy(s.Id) {
				run, err := dc.GetContainerRunInfo(ctx, current.ContainerId)
				health, herr := dc.GetContainerStatus(ctx, current.ContainerId)
				sample := collector.GetMetrics(s.Id)
				if err == nil && herr == nil && run.Running && !run.Paused &&
					health == v1.ServerStatus_SERVER_STATUS_RUNNING && sample != nil &&
					sample.SlpAvailable && sample.SLPLastUpdated.After(run.StartedAt) {
					manager.setStatus(ctx, current, health)
					t.Logf("%s ready: Docker running, Minecraft SLP %q, online=%d", s.Name, sample.Motd, sample.PlayersOnline)
					return current
				}
			}
			time.Sleep(time.Second)
		}
		t.Fatalf("%s did not reach real Minecraft readiness: %v", s.Name, ctx.Err())
		return nil
	}
	status := func(host string) *minecraft.SLPResult {
		t.Helper()
		p := packravenProxyStatus(t, port, host)
		return p
	}
	assertState := func(s *v1.Server, wanted v1.ServerStatus) {
		t.Helper()
		if current := get(s.Id); current.Status != wanted {
			t.Fatalf("%s status: got %s, want %s", s.Name, current.Status, wanted)
		}
	}
	stopped := v1.ServerStatus_SERVER_STATUS_STOPPED
	paused := v1.ServerStatus_SERVER_STATUS_PAUSED
	running := v1.ServerStatus_SERVER_STATUS_RUNNING
	if p := status(packHost); !strings.Contains(strings.ToLower(p.Version.Name), "offline") {
		t.Fatalf("expected synthetic offline status: %s", p.Version.Name)
	}
	assertState(pack, stopped)
	if manager.Busy(pack.Id) || get(pack.Id).ContainerId != "" {
		t.Fatal("status ping unexpectedly started pack")
	}
	// Cold login should receive proxy's reconnect response, not authenticate.
	if id, payload := packravenProxyLogin(t, port, forgeHost); id != 0 || !strings.Contains(strings.ToLower(packravenDisconnectText(payload)), "starting") {
		t.Fatalf("cold login did not receive start message: id=%d, %q", id, payload)
	}
	t.Log("offline status left BMC4 stopped; incoming login initiated native provisioning")
	pack = ready(pack)

	// A second real Minecraft server deliberately shares the exact same proxy port.
	if err := manager.Start(ctx, vanilla.Id); err != nil {
		t.Fatal(err)
	}
	vanilla = ready(vanilla)
	for host, want := range map[string]string{packHost: packMOTD, vanillaHost: vanillaMOTD} {
		p := status(host)
		if !strings.Contains(string(p.Description), want) || p.Players.Online != 0 {
			t.Fatalf("wrong backend for %s: %+v", host, p)
		}
	}
	t.Log("both real Minecraft backends answered distinct hostnames on one TCP listener")
	if err := manager.Stop(ctx, vanilla.Id); err != nil {
		t.Fatal(err)
	}

	manifest := filepath.Join(pack.DataPath, runtimespec.StateDir, runtimespec.ManifestFileName)
	before, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the real idle policy on fresh SLP counts, using short timeouts
	// and driving the watcher's check directly instead of waiting for its 30s tick.
	props, err := store.GetServerProperties(ctx, pack.Id)
	if err != nil {
		t.Fatal(err)
	}
	enabled, one := true, int32(1)
	props.EnableAutopause, props.EnableAutostop = &enabled, &enabled
	props.AutopauseTimeoutInit, props.AutopauseTimeoutEst = &one, &one
	props.AutostopTimeoutInit, props.AutostopTimeoutEst = &one, &one
	if err := store.UpdateServerProperties(ctx, props); err != nil {
		t.Fatal(err)
	}
	waitIdle := func(want v1.ServerStatus) {
		t.Helper()
		end := time.Now().Add(3*time.Minute)
		for time.Now().Before(end) && ctx.Err() == nil {
			if get(pack.Id).Status == want && !manager.Busy(pack.Id) {
				return
			}
			manager.checkIdleServers()
			time.Sleep(time.Second)
		}
		t.Fatalf("idle policy did not reach %s: %s", want, get(pack.Id).Status)
	}
	waitIdle(paused)
	isPaused, err := dc.IsContainerPaused(ctx, pack.ContainerId)
	if err != nil || !isPaused {
		t.Fatalf("not actually Docker-paused: %v / %v", isPaused, err)
	}
	if p := status(packHost); p.Version.Name != "zZz" {
		t.Fatalf("expected synthetic sleeping status: %s", p.Version.Name)
	}
	assertState(pack, paused)
	// An online-mode Forge login start must wake Docker and reach a real
	// Minecraft encryption challenge. No account is used or authenticated.
	// Also check that the proxy forwards the Forge marker without stripping it:
	// an old FML2 client is explicitly rejected by this FML3 backend.
	if id, payload := packravenProxyLogin(t, port, packHost+"\x00FML2\x00"); id != 0 ||
		!strings.Contains(packravenDisconnectText(payload), "Got net version 2 this server is net version 3") {
		t.Fatalf("expected Forge itself to reject the old marker: id=%d %q", id, payload)
	}
	assertState(pack, running)
	if id, payload := packravenProxyLogin(t, port, forgeHost); id != 1 {
		t.Fatalf("paused login did not reach backend encryption challenge: id=%d %q", id, payload)
	}
	assertState(pack, running)
	if p := status(packHost); !strings.Contains(string(p.Description), packMOTD) {
		t.Fatalf("woken route did not reach BMC4: %s", p.Description)
	}
	t.Log("native autopause succeeded; status did not wake; Forge login resumed the real backend and preserved network markers")
	waitIdle(paused)
	waitIdle(stopped)
	if manager.StopRequestedBy(pack.Id) != "autostop" {
		t.Fatalf("stop was not initiated by the idle policy: %q", manager.StopRequestedBy(pack.Id))
	}
	if _, err := os.Stat(filepath.Join(pack.DataPath, "world", "level.dat")); err != nil {
		t.Fatalf("world was not saved: %v", err)
	}
	state, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Running}} {{.State.OOMKilled}} {{.State.ExitCode}}", pack.ContainerId).Output()
	if v := strings.TrimSpace(string(state)); err != nil || (v != "false false 0" && v != "false false 143") {
		t.Fatalf("unclean autostop: %s (%v)", v, err)
	}
	latest, err := os.ReadFile(filepath.Join(pack.DataPath, "logs", "latest.log"))
	if err != nil || !strings.Contains(string(latest), "Saving") {
		t.Fatalf("missing world save in log: %v", err)
	}
	t.Log("native autostop unpaused and gracefully saved the BMC4 world")
	// Keep idle disabled for the final cold-start check.
	disabled := false
	props, err = store.GetServerProperties(ctx, pack.Id)
	if err != nil {
		t.Fatal(err)
	}
	props.EnableAutopause, props.EnableAutostop = &disabled, &disabled
	if err := store.UpdateServerProperties(ctx, props); err != nil {
		t.Fatal(err)
	}
	if p := status(packHost); !strings.Contains(strings.ToLower(p.Version.Name), "offline") {
		t.Fatalf("after autostop, expected offline status: %s", p.Version.Name)
	}
	assertState(pack, stopped)
	if id, payload := packravenProxyLogin(t, port, forgeHost); id != 0 || !strings.Contains(strings.ToLower(packravenDisconnectText(payload)), "starting") {
		t.Fatalf("second cold login did not request restart: id=%d %q", id, payload)
	}
	pack = ready(pack)
	after, err := os.ReadFile(manifest)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("cold wake unexpectedly rewrote provision manifest: %v", err)
	}
	if id, payload := packravenProxyLogin(t, port, forgeHost); id != 1 {
		t.Fatalf("reconnect after cold wake did not reach encryption challenge: id=%d %q", id, payload)
	}
	if p := status(packHost); !strings.Contains(string(p.Description), packMOTD) {
		t.Fatalf("reconnected route did not reach BMC4: %s", p.Description)
	}
	if err := manager.Stop(ctx, pack.Id); err != nil {
		t.Fatal(err)
	}
	t.Log("second cold wake reused installation, reached Minecraft and stopped cleanly")
}

func packravenProxyConnect(t *testing.T, port int, host string, next mcproto.VarInt) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(25*time.Second)); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	if err := mcproto.WriteHandshakePacket(conn, &mcproto.HandshakePacket{
		ProtocolVersion: 763, ServerAddress: host, ServerPort: uint16(port), NextState: next,
	}); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	return conn
}

func packravenProxyFrame(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	length, err := mcproto.ReadVarInt(conn)
	if err != nil || length <= 0 || length > 1<<20 {
		t.Fatalf("proxy packet length %d: %v", length, err)
	}
	body := make([]byte, int(length))
	if _, err := io.ReadFull(conn, body); err != nil {
		t.Fatal(err)
	}
	return body
}

func packravenProxyStatus(t *testing.T, port int, host string) *minecraft.SLPResult {
	t.Helper()
	conn := packravenProxyConnect(t, port, host, mcproto.NextStateStatus)
	defer conn.Close()
	if err := mcproto.WriteFramed(conn, []byte{0}); err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(packravenProxyFrame(t, conn))
	id, err := mcproto.ReadVarInt(r)
	if err != nil || id != 0 {
		t.Fatalf("unexpected status packet id %d: %v", id, err)
	}
	// Match DiscoPanel's own SLP parser: Forge can append data beyond
	// the length-prefixed status JSON. Read only the declared string.
	statusJSON, err := mcproto.ReadString(r, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var result minecraft.SLPResult
	if err := json.Unmarshal([]byte(statusJSON), &result); err != nil {
		t.Fatal(err)
	}
	ping := []byte{1, 0, 0, 0, 0, 0, 0, 0, 42}
	if err := mcproto.WriteFramed(conn, ping); err != nil {
		t.Fatal(err)
	}
	if got := packravenProxyFrame(t, conn); !bytes.Equal(got, ping) {
		t.Fatalf("invalid pong: %x", got)
	}
	return &result
}

// Login disconnects contain a length-prefixed chat component. DiscoPanel
// renders the title one colored character at a time, so flatten its text.
func packravenDisconnectText(payload []byte) string {
	r := bytes.NewReader(payload)
	n, err := mcproto.ReadVarInt(r)
	if err != nil || int(n) != r.Len() {
		return ""
	}
	type component struct {
		Text  string      `json:"text"`
		Extra []component `json:"extra"`
	}
	var root component
	if err := json.NewDecoder(r).Decode(&root); err != nil {
		return ""
	}
	var flatten func(component) string
	flatten = func(c component) string {
		out := c.Text
		for _, child := range c.Extra {
			out += flatten(child)
		}
		return out
	}
	return flatten(root)
}

func packravenProxyLogin(t *testing.T, port int, host string) (mcproto.VarInt, []byte) {
	t.Helper()
	conn := packravenProxyConnect(t, port, host, mcproto.NextStateLogin)
	defer conn.Close()
	// Protocol 763 login start: username and no optional UUID.
	username := "PackravenTest"
	body := append([]byte{0, byte(len(username))}, []byte(username)...)
	body = append(body, 0)
	if err := mcproto.WriteFramed(conn, body); err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(packravenProxyFrame(t, conn))
	id, err := mcproto.ReadVarInt(r)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return id, payload
}
