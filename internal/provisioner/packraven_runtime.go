// Runtime metadata from Packraven's bundled Forge/NeoForge installer or Fabric launcher.
package provisioner

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
)

const (
	packravenFabricLauncher = "fabric-server-launch.jar"
	packravenReadme         = "PLEASE READ - IMPORTANT!.txt"
	// Bound both outer JAR inflation and each inner metadata entry. We never
	// extract or execute anything from the nested archive during inspection.
	maxPackravenRuntimeBytes  = 64 << 20
	maxPackravenMetadataBytes = 1 << 20
	maxPackravenRuntimeJars   = 4
)

var packravenVersionID = regexp.MustCompile(`^[0-9][0-9A-Za-z._+-]{0,127}$`)

// Reports the runtime family of files shipped by current and legacy Packraven.
func packravenInstallerFamily(rel string) string {
	if path.Clean(rel) != rel {
		return ""
	}
	dir, base := path.Dir(rel), path.Base(rel)
	if dir != "." && dir != "packraven" {
		return ""
	}
	if !strings.HasSuffix(base, "-installer.jar") {
		return ""
	}
	for _, family := range []string{"forge", "neoforge"} {
		if strings.HasPrefix(base, family+"-") {
			return family
		}
	}
	return ""
}

// Inspects only the known root or packraven/ runtime files, not mod jars.
func packravenRuntimeEvidence(reader *zip.Reader, manifest *packravenManifest) (packEvidence, error) {
	var ev packEvidence
	var total uint64
	seen := make(map[string]bool)
	for _, f := range reader.File {
		name := strings.TrimPrefix(f.Name, "./")
		if !strings.HasPrefix(name, manifest.Prefix) {
			continue
		}
		rel := strings.TrimPrefix(name, manifest.Prefix)
		family := packravenInstallerFamily(strings.TrimSuffix(rel, "/"))
		if strings.TrimSuffix(rel, "/") == packravenFabricLauncher {
			family = "fabric"
		}
		if family == "" {
			continue
		}
		if seen[rel] {
			return packEvidence{}, fmt.Errorf("duplicate Packraven runtime file %q", rel)
		}
		seen[rel] = true
		if len(seen) > maxPackravenRuntimeJars || !f.Mode().IsRegular() ||
			f.UncompressedSize64 > maxPackravenRuntimeBytes-total {
			return packEvidence{}, fmt.Errorf("invalid or oversized Packraven runtime file %q", rel)
		}
		total += f.UncompressedSize64
		candidate, err := readPackravenRuntimeJar(f, family)
		if err != nil {
			return packEvidence{}, fmt.Errorf("Packraven runtime %q: %w", rel, err)
		}
		if ev.loaderID != "" && (ev.loaderID != candidate.loaderID || ev.mcVersion != candidate.mcVersion) {
			return packEvidence{}, fmt.Errorf("conflicting Packraven runtime versions: %s for Minecraft %s and %s for Minecraft %s", ev.loaderID, ev.mcVersion, candidate.loaderID, candidate.mcVersion)
		}
		ev = candidate
	}
	return ev, nil
}

func readPackravenRuntimeJar(f *zip.File, family string) (packEvidence, error) {
	data, err := readZipFileLimit(f, maxPackravenRuntimeBytes+1)
	if err != nil {
		return packEvidence{}, err
	}
	if len(data) > maxPackravenRuntimeBytes {
		return packEvidence{}, fmt.Errorf("runtime JAR exceeds the size limit")
	}
	jar, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return packEvidence{}, fmt.Errorf("unreadable runtime JAR: %w", err)
	}
	if family == "fabric" {
		props, err := packravenJarMetadata(jar, "install.properties")
		if err != nil {
			return packEvidence{}, err
		}
		return parsePackravenFabricProperties(props)
	}
	profile, err := packravenJarMetadata(jar, "install_profile.json")
	if err != nil {
		return packEvidence{}, err
	}
	version, err := packravenJarMetadata(jar, "version.json")
	if err != nil {
		return packEvidence{}, err
	}
	return parsePackravenInstallerMetadata(path.Base(f.Name), family, profile, version)
}

// Reads exactly one regular metadata entry. Missing optional metadata is nil;
// duplicate names, directories and oversized or unreadable entries are errors.
func packravenJarMetadata(jar *zip.Reader, name string) ([]byte, error) {
	var entry *zip.File
	for _, f := range jar.File {
		if strings.TrimSuffix(strings.TrimPrefix(f.Name, "./"), "/") != name {
			continue
		}
		if entry != nil {
			return nil, fmt.Errorf("duplicate JAR metadata %q", name)
		}
		entry = f
	}
	if entry == nil {
		return nil, nil
	}
	if !entry.Mode().IsRegular() || entry.UncompressedSize64 > maxPackravenMetadataBytes {
		return nil, fmt.Errorf("invalid or oversized JAR metadata %q", name)
	}
	data, err := readZipFileLimit(entry, maxPackravenMetadataBytes+1)
	if err != nil {
		return nil, err
	}
	if len(data) > maxPackravenMetadataBytes {
		return nil, fmt.Errorf("JAR metadata %q exceeds the size limit", name)
	}
	return data, nil
}

type packravenVersionMetadata struct {
	ID           string `json:"id"`
	InheritsFrom string `json:"inheritsFrom"`
}

type packravenInstallerProfile struct {
	Minecraft string `json:"minecraft"`
	Version   string `json:"version"`
	// Older Forge installers put the Minecraft version and version info here.
	Install struct {
		Minecraft string `json:"minecraft"`
	} `json:"install"`
	VersionInfo packravenVersionMetadata `json:"versionInfo"`
}

func parsePackravenInstallerMetadata(filename, family string, profileData, versionData []byte) (packEvidence, error) {
	var profile packravenInstallerProfile
	var version packravenVersionMetadata
	if profileData != nil {
		if err := json.Unmarshal(profileData, &profile); err != nil {
			return packEvidence{}, fmt.Errorf("invalid install_profile.json: %w", err)
		}
	}
	if versionData != nil {
		if err := json.Unmarshal(versionData, &version); err != nil {
			return packEvidence{}, fmt.Errorf("invalid version.json: %w", err)
		}
	}
	// NeoForge's numbering has changed with Minecraft releases. Read the
	// declared Minecraft version rather than attempting to infer it from 21.x.
	var mc string
	for _, candidate := range []string{profile.Minecraft, profile.Install.Minecraft, version.InheritsFrom, profile.VersionInfo.InheritsFrom} {
		if candidate == "" {
			continue
		}
		if mc != "" && mc != candidate {
			return packEvidence{}, fmt.Errorf("conflicting Minecraft versions in installer metadata")
		}
		mc = candidate
	}
	if !validPackravenVersion(mc) {
		return packEvidence{}, fmt.Errorf("installer does not declare a valid Minecraft version")
	}
	// Packraven ships the official Maven installer under its original filename.
	// Forge includes the game version in the artifact coordinate; NeoForge
	// uses just the loader version.
	stem, ok := strings.CutPrefix(filename, family+"-")
	if !ok {
		return packEvidence{}, fmt.Errorf("unexpected installer filename")
	}
	loaderVersion, ok := strings.CutSuffix(stem, "-installer.jar")
	if !ok {
		return packEvidence{}, fmt.Errorf("unexpected installer filename")
	}
	if family == "forge" {
		loaderVersion, ok = strings.CutPrefix(loaderVersion, mc+"-")
		if !ok {
			return packEvidence{}, fmt.Errorf("Forge installer filename disagrees with Minecraft metadata")
		}
	}
	if !validPackravenVersion(loaderVersion) {
		return packEvidence{}, fmt.Errorf("invalid installer loader version")
	}
	// Cross-check metadata IDs where present, including the historical
	// Forge IDs that include the game version twice.
	for _, id := range []string{profile.Version, version.ID, profile.VersionInfo.ID} {
		if id != "" && !packravenMatchesInstallerVersion(id, family, mc, loaderVersion) {
			return packEvidence{}, fmt.Errorf("installer version metadata disagrees with filename")
		}
	}
	return loaderIDEvidence(family+"-"+loaderVersion, mc), nil
}

func packravenMatchesInstallerVersion(id, family, mc, version string) bool {
	id = strings.ToLower(id)
	family = strings.ToLower(family)
	mc = strings.ToLower(mc)
	version = strings.ToLower(version)
	for _, prefix := range []string{"", family + "-", mc + "-", mc + "-" + family + "-", mc + "-" + family + mc + "-", mc + "-" + family} {
		if id == prefix+version {
			return true
		}
	}
	return false
}

// Fabric Meta writes literal keys into install.properties in its server jar.
func parsePackravenFabricProperties(data []byte) (packEvidence, error) {
	values := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		key = strings.TrimSpace(key)
		if key != "game-version" && key != "fabric-loader-version" {
			continue
		}
		if _, exists := values[key]; !ok || exists {
			return packEvidence{}, fmt.Errorf("malformed or duplicate Fabric launcher property %q", key)
		}
		values[key] = strings.TrimSpace(value)
	}
	mc, loaderVersion := values["game-version"], values["fabric-loader-version"]
	if !validPackravenVersion(mc) || !validPackravenVersion(loaderVersion) {
		return packEvidence{}, fmt.Errorf("Fabric launcher is missing valid game-version or fabric-loader-version properties")
	}
	return loaderIDEvidence("fabric-"+loaderVersion, mc), nil
}

func validPackravenVersion(version string) bool {
	return packravenVersionID.MatchString(version) && !strings.Contains(version, "..")
}
