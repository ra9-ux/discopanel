package provisioner

import (
	"archive/zip"
	"testing"
)

func TestPackravenRecommendations(t *testing.T) {
	for _, tc := range []struct {
		name, script, args string
		graal, ram         int
	}{
		{"BMC4", "GRAALVM=\"21\"\n", "-Xmx6G\n-XX:-UseBASE64Intrinsics\n", 21, 8192},
		{"GraalVM patch release", "GRAALVM=\"21.0.7\"\n", "", 21, 0},
		{"GraalVM minor release", "GRAALVM='25.1'\n", "", 25, 0},
		{"GraalVM invalid suffix", "GRAALVM=\"21.0.7.1\"\n", "", 0, 0},
		{"GraalVM mismatched quotes", "GRAALVM='21.0.7\"\n", "", 0, 0},
		{"comments", "# GRAALVM=25\nGRAALVM='21'\r\n", "# -Xmx32G\n-Xmx1024M\n", 21, 1366},
		{"shell", "GRAALVM=$(touch /tmp/not-run)\n", "-Xmx6G -javaagent:evil.jar\n", 0, 0},
		{"duplicates", "GRAALVM=21\nGRAALVM=25\n", "-Xmx6G\n-Xmx8G\n", 0, 0},
		{"bounds", "GRAALVM=\n", "-Xmx99999G\n", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := writePackravenTestArchive(t,
				packravenTestEntry{name: "pack/run.sh", body: tc.script},
				packravenTestEntry{name: "pack/user_jvm_args.txt", body: tc.args},
			)
			reader, err := zip.OpenReader(archive)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			graal, ram := packravenRecommendations(&reader.Reader, "pack/")
			if graal != tc.graal || ram != tc.ram {
				t.Fatalf("got GraalVM %d / %d MB; want %d / %d MB", graal, ram, tc.graal, tc.ram)
			}
		})
	}
}

func TestPackravenGameplayAndJVMAdvice(t *testing.T) {
	archive := writePackravenTestArchive(t,
		packravenTestEntry{name: packravenDownloadList, body: "# bundled"},
		packravenTestEntry{name: "packraven/forge-1.20.1-47.4.20-installer.jar", body: packravenTestForgeJar(t)},
		packravenTestEntry{name: "server.properties", body: "allow-flight=true\ndifficulty=normal\nmotd=Better MC\nonline-mode=false\nrcon.password=secret\nserver-port=1234\n"},
		packravenTestEntry{name: "user_jvm_args.txt", body: "# advice\n-Xmx6G\n-Xms4G\n-XX:-UseBASE64Intrinsics\n-javaagent:a.jar\n"},
	)
	insp, err := InspectPackArchive(archive)
	if err != nil {
		t.Fatal(err)
	}
	props := insp.PackravenGameplay
	if len(props) != 3 || props["allow-flight"] != "true" || props["difficulty"] != "normal" || props["motd"] != "Better MC" {
		t.Fatalf("unexpected safe Packraven properties: %v", props)
	}
	if insp.PackravenJVM != "-XX:-UseBASE64Intrinsics\n-javaagent:a.jar" || insp.RecommendedRAM != 8192 {
		t.Fatalf("unexpected JVM advice: %q, RAM: %d", insp.PackravenJVM, insp.RecommendedRAM)
	}
	ordinary := writePackravenTestArchive(t, packravenTestEntry{name: "server.properties", body: "allow-flight=true"})
	insp, err = InspectPackArchive(ordinary)
	if err != nil || len(insp.PackravenGameplay) != 0 || insp.PackravenJVM != "" {
		t.Fatalf("ordinary server pack must not receive Packraven defaults: %v, %v", insp, err)
	}
}

func TestPackravenGameplayAdviceRejectsAmbiguousValues(t *testing.T) {
	archive := writePackravenTestArchive(t,
		packravenTestEntry{name: packravenDownloadList, body: "# bundled"},
		packravenTestEntry{name: "server.properties", body: "allow-flight=true\nallow-flight=false\ndifficulty=unknown\nmotd=unsafe\\\n"},
	)
	insp, err := InspectPackArchive(archive)
	if err != nil || len(insp.PackravenGameplay) != 0 {
		t.Fatalf("invalid or duplicate values must be ignored: %v, %v", insp, err)
	}
}
