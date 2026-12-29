// Package main builds the Windows resource used by both Explorer and Wails.
package main

import (
	"image/png"
	"os"

	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	f, e := os.Open("assets/ProxyCore.png")
	must(e)
	img, e := png.Decode(f)
	must(e)
	must(f.Close())
	icon, e := winres.NewIconFromResizedImage(img, []int{256, 128, 96, 64, 48, 40, 32, 24, 20, 16})
	must(e)
	ico, e := os.Create("assets/ProxyCore.ico")
	must(e)
	must(icon.SaveICO(ico))
	must(ico.Close())
	var resources winres.ResourceSet
	// Wails loads icon group 3 for the main window.
	must(resources.SetIcon(winres.ID(3), icon))
	info := version.Info{FileVersion: [4]uint16{0, 4, 2, 0}, ProductVersion: [4]uint16{0, 4, 2, 0}}
	for k, v := range map[string]string{version.ProductName: "ProxyCore", version.FileDescription: "ProxyCore", version.OriginalFilename: "ProxyCore.exe", version.ProductVersion: "0.4.2", version.FileVersion: "0.4.2.0"} {
		must(info.Set(0, k, v))
	}
	resources.SetVersionInfo(info)
	out, e := os.Create("icon_windows_amd64.syso")
	must(e)
	must(resources.WriteObject(out, winres.ArchAMD64))
	must(out.Close())
}
