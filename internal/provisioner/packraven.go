// Packraven server pack download manifests (legacy and current layouts).
package provisioner

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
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
	evidence packEvidence
	Prefix   string
	Files    []packravenFile
}

// Validate the full archive before dispatching to the native loader.
func inspectPackraven(reader *zip.Reader) (*packravenManifest, error) {
	pack, err := readPackravenManifest(reader)
	if err != nil || pack == nil {
		return nil, err
	}
	if len(reader.File)+len(pack.Files) > pkgfiles.MaxExtractFiles {
		return nil, fmt.Errorf("too many Packraven entries")
	}
	paths := make(map[string]bool)
	var total uint64
	for _, file := range pack.Files {
		paths[strings.ToLower(file.Path)] = false
		total += uint64(file.Size)
	}
	for _, entry := range reader.File {
		name := strings.TrimSuffix(entry.Name, "/")
		if !safePackravenPath(name) || (!entry.Mode().IsRegular() && !entry.Mode().IsDir()) {
			return nil, fmt.Errorf("unsafe Packraven entry %q", entry.Name)
		}
		if entry.UncompressedSize64 > 1<<30 || entry.UncompressedSize64 > uint64(pkgfiles.MaxExtractBytes)-total {
			return nil, fmt.Errorf("oversized Packraven entry %q", entry.Name)
		}
		total += entry.UncompressedSize64
		if entry.Name == pack.Prefix {
			continue
		}
		if pack.Prefix != "" && !strings.HasPrefix(entry.Name, pack.Prefix) {
			return nil, fmt.Errorf("invalid Packraven archive root")
		}
		rel := strings.ToLower(strings.TrimPrefix(name, pack.Prefix))
		if _, exists := paths[rel]; exists {
			return nil, fmt.Errorf("duplicate Packraven path %q", rel)
		}
		paths[rel] = entry.Mode().IsDir()
	}
	for rel := range paths {
		for parent := path.Dir(rel); parent != "."; parent = path.Dir(parent) {
			if dir, exists := paths[parent]; exists && !dir {
				return nil, fmt.Errorf("conflicting Packraven path %q", rel)
			}
		}
	}
	pack.evidence, err = packravenRuntimeEvidence(reader, pack)
	if err != nil {
		return nil, err
	}
	if _, ok := packLoaderInstallers[pack.evidence.loader]; !ok {
		return nil, fmt.Errorf("Packraven requires a supported loader with valid metadata")
	}
	return pack, nil
}

// Returns nil for other formats, but an error for a recognized malformed pack.
func readPackravenManifest(reader *zip.Reader) (*packravenManifest, error) {
	manifest, err := readPackravenRoot(reader, "")
	if manifest != nil || err != nil {
		return manifest, err
	}
	if prefix := commonZipRoot(reader); prefix != "" {
		return readPackravenRoot(reader, prefix)
	}
	for _, entry := range reader.File {
		_, tail, _ := strings.Cut(entry.Name, "/")
		if tail == packravenDownloadList || tail == packravenLegacyDownloadList {
			return nil, fmt.Errorf("invalid Packraven archive root")
		}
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

	if current != nil && legacy != nil {
		return nil, fmt.Errorf("conflicting Packraven manifests")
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
	return &packravenManifest{Prefix: prefix, Files: files}, nil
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
		if err != nil || size <= 0 || size > 1<<30 || sizeText == "" || strings.ContainsAny(sizeText, "+-") {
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
	if !safePackravenPath(rel) {
		return false
	}
	// The official generator only lists mods and datapacks; all other files are ZIP overrides.
	return (strings.HasPrefix(rel, "mods/") && strings.EqualFold(path.Ext(rel), ".jar")) || strings.HasPrefix(rel, "datapacks/")
}

func safePackravenPath(rel string) bool {
	if !fs.ValidPath(rel) || rel == "." || !filepath.IsLocal(rel) || strings.ContainsAny(rel, "\\:") || strings.IndexFunc(rel, unicode.IsControl) >= 0 {
		return false
	}
	for _, part := range strings.Split(rel, "/") {
		if strings.TrimRight(part, ". ") != part {
			return false
		}
	}
	return true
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
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil && !netguard.PublicAddress(addr) {
		return false
	}
	return true
}
