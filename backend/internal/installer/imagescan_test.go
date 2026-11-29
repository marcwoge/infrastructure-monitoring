// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package installer

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ironwatch/internal/imagescan"
)

// imageScanScript returns the image scan helper as linux.sh installs it.
func imageScanScript(t *testing.T) string {
	t.Helper()
	out, ok := Render("linux.sh", "http://ironwatch.example:8080", Options{})
	if !ok {
		t.Fatal("linux.sh not rendered")
	}
	s := string(out)
	start := "cat > /usr/local/lib/ironwatch/image-scan <<'EOF'\n"
	i := strings.Index(s, start)
	if i < 0 {
		t.Fatal("linux.sh does not install the image scan helper")
	}
	body := s[i+len(start):]
	end := strings.Index(body, "\nEOF\n")
	if end < 0 {
		t.Fatal("image scan helper not terminated")
	}
	if !strings.Contains(s, "systemctl enable --now ironwatch-image-scan.timer") {
		t.Fatal("image scan timer not enabled")
	}
	return body[:end+1]
}

const (
	nginxID  = "sha256:a8758716bb6aa4d90071160d27028fe4eaee7ce8166221a97d30440c8eac2be6"
	backupID = "sha256:0f5e2b3c4d1a6978e8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3928170f6e5d4c3b2"
)

// fakeTools writes docker, trivy and curl stand-ins into a directory. curl records each request (URL and body)
// in calls/ and answers the image list with "scan" lines for both images. trivy fails for the backup image.
func fakeTools(t *testing.T, withTrivy bool) (bin, calls string) {
	t.Helper()
	root := t.TempDir()
	bin, calls = filepath.Join(root, "bin"), filepath.Join(root, "calls")
	for _, d := range []string{bin, calls} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	report, _ := filepath.Abs(filepath.Join("..", "imagescan", "testdata", "trivy-nginx.json"))
	sbom, _ := filepath.Abs(filepath.Join("..", "imagescan", "testdata", "sbom-nginx.cdx.json"))
	tools := map[string]string{
		"docker": `#!/bin/sh
case "$1 $2" in
  "info "*) exit 0 ;;
  "image ls") echo ` + nginxID + `; echo ` + backupID + `; echo ` + nginxID + ` ;;
  "image inspect")
    eval "id=\${$#}"
    case $id in
      ` + nginxID + `) echo "` + nginxID + ` nginx:1.25.3,nginx:latest nginx@sha256:4c0fdaa8b6341bfdeca5f18f7837462c80cff90527ee35ef185571e1c327beac" ;;
      ` + backupID + `) echo "` + backupID + ` registry.example.org/tools/backup:3.2 -" ;;
    esac ;;
  "ps -aq") echo c1; echo c2 ;;
  "inspect --format")
    eval "id=\${$#}"
    case $id in
      c1) echo "/web ` + nginxID + ` true" ;;
      c2) echo "/backup ` + backupID + ` false" ;;
    esac ;;
esac
`,
		"curl": `#!/bin/sh
out=""; body=""; url=""
while [ $# -gt 0 ]; do
  case $1 in
    -o) out=$2; shift ;;
    --data-binary) body=${2#@}; shift ;;
    -H|-w|--max-time) shift ;;
    -*) ;;
    *) url=$1 ;;
  esac
  shift
done
n=$(ls "` + calls + `" | grep -c 'url$')
echo "$url" > "` + calls + `/$n.url"
gzip -dc "$body" > "` + calls + `/$n.body" 2>/dev/null || cp "$body" "` + calls + `/$n.body"
case $url in
  */agent/images\?*) printf 'scan ` + nginxID + `\nscan ` + backupID + `\nignored line\n' > "$out"; printf 200 ;;
  *) : > "$out"; printf 204 ;;
esac
`,
	}
	if withTrivy {
		tools["trivy"] = `#!/bin/sh
case $1 in
  --version) echo "Version: 0.58.1"; echo "Vulnerability DB:"; exit 0 ;;
  image)
    eval "ref=\${$#}"
    echo "$ref" >> "` + calls + `/trivy-refs"
    case $ref in
      nginx:1.25.3) ;;
      *) echo "FATAL image scan error" >&2; exit 1 ;;
    esac
    while [ $# -gt 0 ]; do [ "$1" = --output ] && cp "` + report + `" "$2"; shift; done ;;
  convert)
    while [ $# -gt 0 ]; do [ "$1" = --output ] && cp "` + sbom + `" "$2"; shift; done ;;
esac
`
	}
	for name, body := range tools {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return bin, calls
}

// agentDir writes the agent's configuration files; assigned adds the module's marker to its configuration.
func agentDir(t *testing.T, assigned bool) string {
	t.Helper()
	dir := t.TempDir()
	module := "declare \"agent\" {\n}\n"
	if assigned {
		module = "declare \"agent\" {\n// ironwatch-imagescan: 24h\n}\n"
	}
	for name, body := range map[string]string{
		"ironwatch-module.alloy": module,
		"ironwatch-module-url":   "https://ironwatch.example.org/agent/module?role=server&site=&virt=&os=linux",
		"ironwatch-auth":         "Authorization: Bearer test\n",
		"ironwatch-agent-key":    "X-Ironwatch-Agent-Key: ik_test\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runImageScan(t *testing.T, script, bin, dir string, args ...string) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, tool := range []string{"awk", "sed", "gzip", "sort"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	path := filepath.Join(t.TempDir(), "image-scan")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, append([]string{path}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "IMAGE_SCAN_DIR="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("image-scan %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestImageScanInventory(t *testing.T) {
	script := imageScanScript(t)
	bin, _ := fakeTools(t, true)
	out := runImageScan(t, script, bin, agentDir(t, true), "inventory")
	// image IDs sorted, each once
	want := "status ok\ntrivy 0.58.1\n" +
		"image " + backupID + " registry.example.org/tools/backup:3.2 -\n" +
		"image " + nginxID + " nginx:1.25.3,nginx:latest nginx@sha256:4c0fdaa8b6341bfdeca5f18f7837462c80cff90527ee35ef185571e1c327beac\n" +
		"container /web " + nginxID + " true\n" +
		"container /backup " + backupID + " false\n"
	if out != want {
		t.Fatalf("inventory:\n%s\nwant:\n%s", out, want)
	}
	inv, err := imagescan.ParseInventory(strings.NewReader(out))
	if err != nil || len(inv.Images) != 2 || inv.TrivyVersion != "0.58.1" {
		t.Fatalf("parsed: %+v, %v", inv, err)
	}

	// without trivy: the images are still listed
	bin, _ = fakeTools(t, false)
	out = runImageScan(t, script, bin, agentDir(t, true), "inventory")
	if !strings.HasPrefix(out, "status trivy_missing\nimage ") {
		t.Fatalf("without trivy:\n%s", out)
	}
}

func TestImageScanRun(t *testing.T) {
	script := imageScanScript(t)
	bin, calls := fakeTools(t, true)
	runImageScan(t, script, bin, agentDir(t, true))

	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(calls, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	base := "https://ironwatch.example.org/agent/images"
	want := []string{
		base + "?id=" + hostname(t),
		base + "/report?id=" + hostname(t) + "&image=" + nginxID + "&trivy=0.58.1",
		base + "/sbom?id=" + hostname(t) + "&image=" + nginxID,
		base + "/report?id=" + hostname(t) + "&image=" + backupID + "&error=failed&trivy=0.58.1",
	}
	for i, w := range want {
		if got := strings.TrimSpace(read(strconv.Itoa(i) + ".url")); got != w {
			t.Errorf("request %d: %s, want %s", i, got, w)
		}
	}
	if _, err := os.Stat(filepath.Join(calls, strconv.Itoa(len(want))+".url")); err == nil {
		t.Error("more requests than expected")
	}
	if inv, err := imagescan.ParseInventory(strings.NewReader(read("0.body"))); err != nil || inv.Status != "ok" || len(inv.Images) != 2 {
		t.Errorf("image list sent: %+v, %v", inv, err)
	}
	if rep, err := imagescan.ParseReport([]byte(read("1.body"))); err != nil || rep.ImageID != nginxID {
		t.Errorf("report sent: %+v, %v", rep, err)
	}
	if n, err := imagescan.ParseSBOM([]byte(read("2.body"))); err != nil || n != 3 {
		t.Errorf("SBOM sent: %d, %v", n, err)
	}
	if read("3.body") != "" {
		t.Error("failed scan sent a body")
	}
	// scanned by tag
	if got := read("trivy-refs"); got != "nginx:1.25.3\nregistry.example.org/tools/backup:3.2\n" {
		t.Errorf("trivy scanned %q", got)
	}
}

func TestImageScanNotAssigned(t *testing.T) {
	script := imageScanScript(t)
	bin, calls := fakeTools(t, true)
	runImageScan(t, script, bin, agentDir(t, false))
	if entries, _ := os.ReadDir(calls); len(entries) != 0 {
		t.Fatalf("requests without the module: %d", len(entries))
	}
}

func hostname(t *testing.T) string {
	out, err := exec.Command("uname", "-n").Output()
	if err != nil {
		t.Skip("no uname")
	}
	return strings.TrimSpace(string(out))
}
