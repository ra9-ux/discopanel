// Packraven server pack download manifests (legacy and current layouts).
package provisioner

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/discohaus/discopanel/internal/netguard"
	pkgfiles "github.com/discohaus/discopanel/pkg/files"
)

const (
	packravenDownloadList       = "packraven/downloads.txt"
	packravenLegacyDownloadList = "packraven-downloads.txt"
	maxPackravenManifestBytes   = 16 << 20
	maxPackravenManifestLine    = 64 << 10
	maxPackravenManifestFiles   = 100000
)

type packravenFile struct {
	SHA1 string
	Size int64
	URL  string
	Path string
}

type packravenManifest struct {
	Prefix       string
	ManifestPath string // Empty for a recognized fully bundled server pack
	Files        []packravenFile
}

// Returns nil for other formats, but an error for a recognized malformed pack.
// A current manifest takes precedence over a legacy one left by an upgrade.
func readPackravenManifest(reader *zip.Reader) (*packravenManifest, error) {
	manifest, err := readPackravenRoot(reader, "")
	if manifest != nil || err != nil {
		return manifest, err
	}
	if prefix := commonZipRoot(reader); prefix != "" {
		return readPackravenRoot(reader, prefix)
	}
	return nil, nil
}

func readPackravenRoot(reader *zip.Reader, prefix string) (*packravenManifest, error) {
	var current, legacy *zip.File
	var downloader, installer, rootInstaller, fabric, readme, runScript, jvmArgs bool
	for _, entry := range reader.File {
		name := strings.TrimPrefix(entry.Name, "./")
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		rel := strings.TrimPrefix(name, prefix)
		// A directory with a manifest name is a malformed manifest, not a generic pack.
		switch strings.TrimSuffix(rel, "/") {
		case packravenDownloadList:
			if current != nil {
				return nil, fmt.Errorf("duplicate Packraven manifest %q", prefix+packravenDownloadList)
			}
			current = entry
		case packravenLegacyDownloadList:
			if legacy != nil {
				return nil, fmt.Errorf("duplicate Packraven manifest %q", prefix+packravenLegacyDownloadList)
			}
			legacy = entry
		case "packraven/download.sh", "packraven/download.ps1", "packraven-downloader.jar":
			downloader = true
		case "run.sh", "run.bat":
			runScript = runScript || entry.Mode().IsRegular()
		case "user_jvm_args.txt":
			jvmArgs = jvmArgs || entry.Mode().IsRegular()
		case packravenFabricLauncher:
			fabric = fabric || entry.Mode().IsRegular()
		case packravenReadme:
			readme = readme || entry.Mode().IsRegular()
		default:
			if packravenInstallerFamily(rel) != "" && entry.Mode().IsRegular() {
				installer = installer || path.Dir(rel) == "packraven"
				rootInstaller = rootInstaller || path.Dir(rel) == "."
			}
		}
	}

	file := current
	if file == nil {
		file = legacy
	}
	if file == nil {
		if downloader {
			return nil, fmt.Errorf("Packraven downloader found without a download manifest")
		}
		// Bundled Fabric and legacy root installer packs lack a dedicated
		// directory. Require the Packraven README marker as well as the
		// generated startup files to avoid classifying ordinary Fabric packs.
		if (installer || (readme && (fabric || rootInstaller))) && runScript && jvmArgs {
			return &packravenManifest{Prefix: prefix}, nil
		}
		return nil, nil
	}
	if !file.Mode().IsRegular() {
		return nil, fmt.Errorf("Packraven manifest %q is not a regular file", file.Name)
	}
	if file.UncompressedSize64 > maxPackravenManifestBytes {
		return nil, fmt.Errorf("Packraven manifest %q exceeds the size limit", file.Name)
	}
	data, err := readZipFileLimit(file, maxPackravenManifestBytes+1)
	if err != nil {
		return nil, fmt.Errorf("read Packraven manifest %q: %w", file.Name, err)
	}
	files, err := parsePackravenManifest(data)
	if err != nil {
		return nil, fmt.Errorf("invalid Packraven manifest %q: %w", file.Name, err)
	}
	return &packravenManifest{Prefix: prefix, ManifestPath: file.Name, Files: files}, nil
}

// Both Packraven manifest layouts use: SHA-1, byte size, HTTPS URL, relative path.
func parsePackravenManifest(data []byte) ([]packravenFile, error) {
	if len(data) > maxPackravenManifestBytes {
		return nil, fmt.Errorf("manifest exceeds the size limit")
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("manifest is not valid UTF-8")
	}
	scanner := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	scanner.Buffer(make([]byte, 4096), maxPackravenManifestLine)
	var files []packravenFile
	var total int64
	seen := make(map[string]bool)
	for lineNo := 1; scanner.Scan(); lineNo++ {
		line := scanner.Text()
		if trimmed := strings.TrimSpace(line); trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if len(files) >= maxPackravenManifestFiles {
			return nil, fmt.Errorf("manifest exceeds the file count limit")
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 4 {
			return nil, fmt.Errorf("line %d: expected four tab-separated fields", lineNo)
		}
		sum, sizeText, rawURL, rel := fields[0], fields[1], fields[2], fields[3]
		if decoded, err := hex.DecodeString(sum); err != nil || len(decoded) != 20 {
			return nil, fmt.Errorf("line %d: invalid SHA-1 checksum", lineNo)
		}
		size, err := strconv.ParseInt(sizeText, 10, 64)
		if err != nil || size < 0 || sizeText == "" || strings.ContainsAny(sizeText, "+-") {
			return nil, fmt.Errorf("line %d: invalid file size", lineNo)
		}
		if size > pkgfiles.MaxExtractBytes-total {
			return nil, fmt.Errorf("line %d: manifest exceeds maximum download size (%d bytes)", lineNo, pkgfiles.MaxExtractBytes)
		}
		total += size
		if !validPackravenURL(rawURL) {
			return nil, fmt.Errorf("line %d: invalid or blocked HTTPS download URL", lineNo)
		}
		if !validPackravenPath(rel) {
			return nil, fmt.Errorf("line %d: invalid download path %q", lineNo, rel)
		}
		key := strings.ToLower(rel)
		if seen[key] {
			return nil, fmt.Errorf("line %d: duplicate download path %q", lineNo, rel)
		}
		seen[key] = true
		files = append(files, packravenFile{SHA1: strings.ToLower(sum), Size: size, URL: rawURL, Path: rel})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read manifest line: %w", err)
	}
	// Reject paths that would have to be both a file and a directory.
	for _, file := range files {
		for parent := path.Dir(strings.ToLower(file.Path)); parent != "."; parent = path.Dir(parent) {
			if seen[parent] {
				return nil, fmt.Errorf("download path %q conflicts with another file", file.Path)
			}
		}
	}
	return files, nil
}

func validPackravenPath(rel string) bool {
	if rel == "" || strings.ContainsAny(rel, "\\:") || strings.IndexFunc(rel, unicode.IsControl) >= 0 || path.Clean(rel) != rel {
		return false
	}
	// The official generator only lists mods and datapacks; all other files are ZIP overrides.
	return strings.HasPrefix(rel, "mods/") || strings.HasPrefix(rel, "datapacks/")
}

func validPackravenURL(rawURL string) bool {
	if strings.IndexFunc(rawURL, unicode.IsControl) >= 0 || strings.ContainsAny(rawURL, " #\\") {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return false
	}
	// Avoid DNS lookups during inspection. The download transport must still guard resolved IPs.
	if netguard.TargetsPrivateOrLoopback(rawURL) {
		return false
	}
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil && netguard.Blocked(addr, false) {
		return false
	}
	return true
}
