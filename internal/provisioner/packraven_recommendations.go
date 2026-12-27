// Reads advisory runtime settings without interpreting a pack's shell scripts.
package provisioner

import (
	"archive/zip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/discohaus/discopanel/pkg/runtimespec"
)

const maxPackravenAdviceBytes = 64 << 10

var packravenGraalVersion = regexp.MustCompile(`^([0-9]{1,2})(?:\.[0-9]+){0,2}$`)
var packravenLevelType = regexp.MustCompile(`^[a-zA-Z0-9_.:/-]{1,128}$`)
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
		case "allow-flight", "difficulty", "motd", "gamemode", "force-gamemode", "generate-structures", "hardcore", "pvp", "view-distance", "simulation-distance", "level-type":
		default:
			continue
		}
		if seen[key] {
			delete(props, key)
			continue
		}
		seen[key] = true
		switch key {
		case "allow-flight", "force-gamemode", "generate-structures", "hardcore", "pvp":
			if value != "true" && value != "false" {
				continue
			}
		case "difficulty":
			switch value {
			case "peaceful", "easy", "normal", "hard":
			default:
				continue
			}
		case "gamemode":
			switch value {
			case "survival", "creative", "adventure", "spectator":
			default:
				continue
			}
		case "view-distance", "simulation-distance":
			n, err := strconv.Atoi(value)
			if err != nil || n < 2 || n > 32 {
				continue
			}
			value = strconv.Itoa(n)
		case "level-type":
			if !packravenLevelType.MatchString(value) {
				continue
			}
		case "motd":
			decoded, ok := decodePackravenMOTD(value)
			if !ok {
				continue
			}
			value = decoded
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

// Decode the literal Java UTF-16 escapes emitted by Packraven. Reject
// malformed surrogate pairs, line injection, and other escape syntax.
func decodePackravenMOTD(value string) (string, bool) {
	if len(value) > 6*256 || !utf8.ValidString(value) {
		return "", false
	}
	var b strings.Builder
	readUnit := func(s string) (rune, bool) {
		if len(s) < 6 || !strings.HasPrefix(s, `\u`) {
			return 0, false
		}
		n, err := strconv.ParseUint(s[2:6], 16, 16)
		return rune(n), err == nil
	}
	for value != "" {
		if value[0] != '\\' {
			r, n := utf8.DecodeRuneInString(value)
			b.WriteRune(r)
			value = value[n:]
			continue
		}
		r, ok := readUnit(value)
		if !ok {
			return "", false
		}
		value = value[6:]
		if utf16.IsSurrogate(r) {
			next, ok := readUnit(value)
			if !ok {
				return "", false
			}
			r = utf16.DecodeRune(r, next)
			if r == unicode.ReplacementChar {
				return "", false
			}
			value = value[6:]
		}
		b.WriteRune(r)
	}
	decoded := b.String()
	if len(decoded) > 256 || strings.Contains(decoded, "\\") || strings.IndexFunc(decoded, unicode.IsControl) >= 0 {
		return "", false
	}
	return decoded, true
}

// Packraven emits a literal exec line ending in nogui [args] "$@".
// Display its bounded trailing argument text; never evaluate shell quoting.
func packravenServerAdvice(reader *zip.Reader, prefix string) string {
	var advice string
	seen := false
	for _, line := range strings.Split(packravenAdviceFile(reader, prefix+"run.sh"), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, `exec "$JAVA" @user_jvm_args.txt `) || !strings.HasSuffix(line, ` "$@"`) {
			continue
		}
		_, rest, ok := strings.Cut(line, " nogui")
		if !ok || seen || !strings.HasPrefix(rest, " ") {
			return ""
		}
		seen = true
		advice = strings.TrimSpace(strings.TrimSuffix(rest, ` "$@"`))
		if len(advice) > 4096 || !utf8.ValidString(advice) || strings.IndexFunc(advice, unicode.IsControl) >= 0 {
			return ""
		}
	}
	return advice
}

// PackravenInitialJVMOptions seeds only the known literal compatibility
// workaround emitted by Packraven for modern HotSpot/GraalVM Java. Existing
// administrator options always win. Never copy arbitrary archive options.
func PackravenInitialJVMOptions(advice string, javaMajor int, existing string) string {
	const flag = "-XX:-UseBASE64Intrinsics"
	if javaMajor < 17 || strings.TrimSpace(existing) != "" {
		return existing
	}
	seen := false
	for _, line := range strings.Split(advice, "\n") {
		switch line {
		case flag:
			seen = true
		case "-XX:+UseBASE64Intrinsics":
			return existing
		}
	}
	if seen {
		return flag
	}
	return existing
}
