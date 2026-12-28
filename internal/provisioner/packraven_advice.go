package provisioner

import (
	"archive/zip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/discohaus/discopanel/pkg/javaversions"
	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
	"github.com/discohaus/discopanel/pkg/runtimespec"
)

var graalAssignment = regexp.MustCompile(`^GRAALVM="([0-9]{1,2})(\.[0-9]+){0,2}"$`)
var heapArgument = regexp.MustCompile(`^-Xm([sx])([1-9][0-9]{0,4}[mMgG])$`)

// Only literal assignments and a small allowlist of HotSpot flags are advisory.
func packravenAdvice(reader *zip.Reader, prefix string) (*v1.PackravenState, error) {
	state := &v1.PackravenState{Files: make(map[string]string)}
	seen := make(map[string]bool)
	for _, entry := range reader.File {
		name := strings.TrimPrefix(entry.Name, prefix)
		if name != "run.sh" && name != "user_jvm_args.txt" {
			continue
		}
		if entry.UncompressedSize64 > 64<<10 {
			continue
		}
		data, err := readZipFileLimit(entry, 64<<10)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if name == "run.sh" {
				if match := graalAssignment.FindStringSubmatch(line); match != nil {
					major, _ := strconv.Atoi(match[1])
					if slices.Contains(javaversions.Graal, major) && !seen["graal"] {
						state.GraalMajor = int32(major)
					} else {
						state.GraalMajor = 0
					}
					seen["graal"] = true
				}
				continue
			}
			switch line {
			case "-XX:-UseBASE64Intrinsics", "-XX:+DisableExplicitGC", "-XX:+AlwaysPreTouch":
				if !slices.Contains(state.JvmFlags, line) {
					state.JvmFlags = append(state.JvmFlags, line)
				}
			}
			match := heapArgument.FindStringSubmatch(line)
			if match == nil {
				continue
			}
			mb := runtimespec.ParseMemoryMB(match[2])
			if seen[match[1]] || mb < 512 || mb > 64*1024 {
				mb = 0
			}
			seen[match[1]] = true
			if match[1] == "x" {
				state.HeapMb = int32(mb)
			} else {
				state.InitialHeapMb = int32(mb)
			}
		}
	}
	return state, nil
}

// Apply settings to the runtime copy only. The saved configuration stays user-owned.
func ApplyPackravenRuntime(server *v1.Server, cfg *v1.ServerProperties, state *v1.PackravenState) {
	if state == nil {
		return
	}
	if cfg.PackravenRespectParameters == nil || cfg.GetPackravenRespectParameters() {
		major := int(state.GraalMajor)
		if server.DockerImage == "" && major >= int(server.JavaVersion) && slices.Contains(javaversions.Graal, major) {
			server.DockerImage = javaversions.GraalTag(major)
		}
		for _, flag := range state.JvmFlags {
			if flag == "-XX:-UseBASE64Intrinsics" && server.JavaVersion < 17 {
				continue
			}
			switch flag {
			case "-XX:-UseBASE64Intrinsics", "-XX:+DisableExplicitGC", "-XX:+AlwaysPreTouch":
				if !slices.Contains(strings.Fields(cfg.GetJvmXxOpts()), flag) {
					value := strings.TrimSpace(cfg.GetJvmXxOpts() + " " + flag)
					cfg.JvmXxOpts = &value
				}
			}
		}
	}
	if !cfg.GetPackravenRespectRam() || state.HeapMb < 512 || state.HeapMb > 64*1024 {
		return
	}
	limit := int64(server.Memory)
	if override := server.GetDockerOverrides().GetMemoryLimit(); override > 0 {
		limit = min(limit, override)
	}
	if limit < 1024 {
		return
	}
	server.MemoryMax = int32(min(int64(state.HeapMb), limit-256))
	server.MemoryMin = min(server.MemoryMin, server.MemoryMax)
	if state.InitialHeapMb >= 512 && state.InitialHeapMb <= server.MemoryMax {
		server.MemoryMin = state.InitialHeapMb
	}
	runtimespec.SyncPropertiesMemory(cfg, server)
}
