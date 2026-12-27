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
