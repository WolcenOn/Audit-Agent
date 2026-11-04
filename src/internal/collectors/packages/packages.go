package packages

import (
	"bufio"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

type Package struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
}

func Collect() ([]Package, error) {
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		out, err := exec.Command("dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${Architecture}\n").Output()
		if err != nil {
			return nil, err
		}
		return parse(out), nil
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		out, err := exec.Command("rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n").Output()
		if err != nil {
			return nil, err
		}
		return parse(out), nil
	}
	return nil, fmt.Errorf("no supported package manager found")
}
func parse(out []byte) []Package {
	var r []Package
	s := bufio.NewScanner(strings.NewReader(string(out)))
	for s.Scan() {
		f := strings.Split(s.Text(), "\t")
		if len(f) >= 2 {
			a := ""
			if len(f) > 2 {
				a = f[2]
			}
			r = append(r, Package{Name: f[0], Version: f[1], Architecture: a})
		}
	}
	sort.Slice(r, func(i, j int) bool { return r[i].Name < r[j].Name })
	return r
}
