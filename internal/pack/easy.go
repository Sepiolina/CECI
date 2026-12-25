package pack

import "runtime"

// Places: the one question everybody can answer.
const (
	PlaceHere    = "here"    // this computer
	PlaceLinux   = "linux"   // a Linux server
	PlaceWindows = "windows" // another Windows computer
)

// Easy returns good answers for a place. For another computer only PublicHost
// is still missing: the address people type to reach it.
func Easy(place string) Options {
	o := Defaults()
	switch place {
	case PlaceLinux:
		o.OS, o.Arch = "linux", "amd64"
	case PlaceWindows:
		o.OS, o.Arch = "windows", "amd64"
	default:
		return o
	}
	o.PublicHost = ""
	o.SuggestServer()
	return o
}

// SuggestServer sets what fits a computer that others use: it runs as a
// service, other computers reach it, and the connection is encrypted.
func (o *Options) SuggestServer() {
	o.Host, o.HTTPS = "0.0.0.0", true
	switch o.OS {
	case "linux":
		o.Runner = RunSystemd
	case "windows":
		o.Runner = RunWinService
	}
}

// Here reports whether the release is for the kind of computer that builds it.
func (o *Options) Here() bool { return o.OS == runtime.GOOS && o.Arch == runtime.GOARCH }
