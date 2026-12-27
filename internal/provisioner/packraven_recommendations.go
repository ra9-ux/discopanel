// Reads advisory runtime settings without interpreting a pack's shell scripts.
package provisioner

import (
	"archive/zip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/discohaus/discopanel/pkg/runtimespec"
)

const maxPackravenAdviceBytes = 64 << 10

var packravenGraalVersion = regexp.MustCompile(`^([0-9]{1,2})(?:\.[0-9]+){0,2}$`)
var packravenHeapArgument = regexp.MustCompile(`^-Xmx([1-9][0-9]{0,4}[mMgG])$`)

// Only read unique, small, regular files at the detected pack root.
func packravenAdviceFile(reader *zip.Reader, name string) string {
	var entry *zip.File
	for _, f := range reader.File {
		if strings.TrimPrefix(f.Name, "./") != name {
			continue
		}
		if entry != nil || !f.Mode().IsRegular() || f.UncompressedSize64 > maxPackravenAdviceBytes {
			return ""
		}
		entry = f
	}
	if entry == nil {
		return ""
	}
	data, err := readZipFileLimit(entry, maxPackravenAdviceBytes+1)
	if err != nil || len(data) > maxPackravenAdviceBytes {
		return ""
	}
	return string(data)
}

// Packraven's generated run.sh uses a literal GRAALVM assignment, and
// user_jvm_args.txt optionally contains -Xmx. These are recommendations,
// not requirements. Do not import arbitrary JVM flags, paths or shell code.
func packravenRecommendations(reader *zip.Reader, prefix string) (graal, memoryMB int) {
	seen := false
	for _, line := range strings.Split(packravenAdviceFile(reader, prefix+"run.sh"), "\n") {
		line = strings.TrimSpace(line)
		value, ok := strings.CutPrefix(line, "GRAALVM=")
		if !ok {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[0] == value[len(value)-1] {
			value = value[1 : len(value)-1]
		}
		// Packraven accepts exact releases such as 21.0.7. DiscoPanel's
		// published runtime images are selected by Java major version.
		m := packravenGraalVersion.FindStringSubmatch(value)
		if seen || m == nil {
			graal = 0
			break
		}
		seen = true
		graal, _ = strconv.Atoi(m[1])
	}

	seen = false
	for _, line := range strings.Split(packravenAdviceFile(reader, prefix+"user_jvm_args.txt"), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-Xmx") {
			continue
		}
		m := packravenHeapArgument.FindStringSubmatch(line)
		if seen || m == nil {
			memoryMB = 0
			break
		}
		seen = true
		heap := runtimespec.ParseMemoryMB(m[1])
		// Suggest a container limit, not just the Java heap. Default heap
		// sizing reserves 25% for overhead. Bound untrusted recommendations.
		if heap >= 512 && heap <= 64*1024 {
			memoryMB = max(1024, (heap*4+2)/3)
		}
	}
	return graal, memoryMB
}

// Read only literal, bounded gameplay values. Security, network, resource and
// panel-managed settings (including online-mode, RCON and watchdog) are never
// adopted from an archive. Reject duplicates rather than guessing precedence.
func packravenGameplayAdvice(reader *zip.Reader, prefix string) map[string]string {
	props := make(map[string]string)
	seen := make(map[string]bool)
	for _, line := range strings.Split(packravenAdviceFile(reader, prefix+"server.properties"), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch key {
		case "allow-flight", "difficulty", "motd":
		default:
			continue
		}
		if seen[key] {
			delete(props, key)
			continue
		}
		seen[key] = true
		switch key {
		case "allow-flight":
			if value != "true" && value != "false" {
				continue
			}
		case "difficulty":
			switch value {
			case "peaceful", "easy", "normal", "hard":
			default:
				continue
			}
		case "motd":
			if len(value) > 256 || !utf8.ValidString(value) || strings.Contains(value, "\\") ||
				strings.IndexFunc(value, unicode.IsControl) >= 0 {
				continue
			}
		}
		props[key] = value
	}
	return props
}

// JVM arguments are untrusted publisher advice. Display a bounded plain-text
// excerpt, excluding heap options managed separately by the panel.
func packravenJVMAdvice(reader *zip.Reader, prefix string) string {
	var lines []string
	total := 0
	for _, line := range strings.Split(packravenAdviceFile(reader, prefix+"user_jvm_args.txt"), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-") || strings.HasPrefix(line, "-Xmx") || strings.HasPrefix(line, "-Xms") ||
			!utf8.ValidString(line) || strings.IndexFunc(line, unicode.IsControl) >= 0 {
			continue
		}
		if len(line) > 512 || total+len(line)+1 > 4096 {
			continue
		}
		lines = append(lines, line)
		total += len(line) + 1
	}
	return strings.Join(lines, "\n")
}
