package services

import (
	"testing"

	storage "github.com/discohaus/discopanel/internal/db"
	v1 "github.com/discohaus/discopanel/pkg/proto/discopanel/v1"
	"github.com/discohaus/discopanel/pkg/runtimespec"
)

func TestPackravenPropertiesBeforeInstallation(t *testing.T) {
	server := &v1.Server{Id: "test", DataPath: t.TempDir()}
	cfg := &v1.ServerProperties{ServerId: server.Id}
	check := func(repair bool) {
		t.Helper()
		categories, err := serverPropertyCategories(cfg, server, hasInstalledPackraven(server))
		mustOK(t, err)
		for _, category := range categories {
			if category.Name == "Packraven" {
				if len(category.Properties) != 4 || category.SupportsModpackRepair != repair {
					t.Fatalf("unexpected Packraven category: %v", category)
				}
				for _, prop := range category.Properties {
					if prop.Key == "packravenBackupUpdate" && prop.GetDefaultValue() != "true" {
						t.Fatal("backup before modpack update must default to enabled")
					}
				}
				return
			}
			if category.SupportsModpackRepair {
				t.Fatalf("unexpected repair action in %s", category.Name)
			}
		}
		t.Fatal("missing Packraven category")
	}
	check(false)
	mustOK(t, runtimespec.WriteManifest(server.DataPath, &v1.Manifest{Version: 1}))
	check(false)
	mustOK(t, runtimespec.WriteManifest(server.DataPath, &v1.Manifest{Version: 1, Packraven: &v1.PackravenState{}}))
	check(true)

	global, err := buildPropertyCategories(&v1.ServerProperties{ServerId: storage.GlobalSettingsID}, nil)
	mustOK(t, err)
	for _, category := range global {
		if category.Name == "Packraven" {
			t.Fatal("Packraven settings must be per server")
		}
	}
}

func TestPackravenPreferencesOnlyAffectInstalledPacks(t *testing.T) {
	updates := map[string]string{"packravenEditorMode": "true"}
	if affectsRunningServer(updates, false) || !affectsRunningServer(updates, true) {
		t.Fatal("unexpected restart policy for Packraven settings")
	}
	updates["motd"] = "Changed"
	if !affectsRunningServer(updates, false) {
		t.Fatal("mixed changes should still apply to the running server")
	}
}
