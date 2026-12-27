// Reads advisory runtime settings without interpreting a pack's shell scripts.
package provisioner

import (
	"archive/zip"
	"regexp"
	"strconv"
	"strings"

	"github.com/discohaus/discopanel/pkg/runtimespec"
)

const maxPackravenAdviceBytes = 64 << 10

var packravenGraalAssignment = regexp.MustCompile(`^GRAALVM=(?:"([0-9]{1,2})"|'([0-9]{1,2})'|([0-9]{1,2}))$`)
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
		if !strings.HasPrefix(line, "GRAALVM=") {
			continue
		}
		m := packravenGraalAssignment.FindStringSubmatch(line)
		if seen || m == nil {
			graal = 0
			break
		}
		seen = true
		for _, value := range m[1:] {
			if value != "" {
				graal, _ = strconv.Atoi(value)
			}
		}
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
