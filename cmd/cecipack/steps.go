package main

import (
	"fmt"
	"path/filepath"

	"ceci/internal/pack"
)

// userPlaceholder stands for the user's name on the server in a command.
const userPlaceholder = "YOU"

// nextStep is one thing to do with a finished release, in the terminal and
// in the graphical helper.
type nextStep struct {
	Text    string `json:"text"`
	Command string `json:"command,omitempty"` // to paste into a terminal on this computer, or on the other one if There
	There   bool   `json:"there,omitempty"`
	Link    string `json:"link,omitempty"`
}

func nextSteps(o *pack.Options, res *pack.Result) []nextStep {
	file := filepath.Base(res.Archive)
	login := "The password is in data" + sep(o) + "initial-admin-password after the first start."
	if o.Runner == pack.RunSystemd || o.Runner == pack.RunWinService {
		login = "You saw the password when you installed it."
	}
	if o.Seed {
		login = "The password is in " + filepath.Base(res.SecretsFile) + "."
	}
	var steps []nextStep
	targz := file != filepath.Base(pack.ArchiveStem(res.Archive))+".zip"
	if o.OS == "linux" && o.Runner == pack.RunSystemd && o.Host == "0.0.0.0" && targz {
		// Both commands run on this computer: no need to know a Linux terminal.
		to := userPlaceholder + "@" + o.PublicHost
		steps = append(steps,
			nextStep{Text: "Send the file to the server. It asks for your password on the server; nothing shows while you type it.",
				Command: fmt.Sprintf(`scp "%s" %s:%s`, res.Archive, to, file)},
			nextStep{Text: "Install it there. When it is done, it shows your CECI password: save it.",
				Command: fmt.Sprintf(`ssh -t %s "sudo tar -xzf %s -C /opt && sudo /opt/CECI/install-service.sh"`, to, file)})
	} else {
		if !o.Here() || o.Host != "127.0.0.1" {
			steps = append(steps, nextStep{Text: "Copy " + file + " to the " + targetName(o) + " computer."})
		}
		if targz {
			steps = append(steps, nextStep{Text: "Unpack it. You get a CECI folder.", Command: "tar -xzf " + file, There: true})
		} else {
			steps = append(steps, nextStep{Text: "Unpack " + file + ". You get a CECI folder."})
		}
		switch {
		case o.Runner == pack.RunPM2:
			steps = append(steps, nextStep{Text: "In the CECI folder, start it.", Command: "pm2 start ecosystem.config.js", There: true},
				nextStep{Text: "Tell pm2 to remember it.", Command: "pm2 save", There: true})
		case o.Runner == pack.RunSystemd:
			steps = append(steps, nextStep{Text: "In the CECI folder, install it.", Command: "sudo ./install-service.sh", There: true})
		case o.Runner == pack.RunWinService:
			steps = append(steps, nextStep{Text: "In the CECI folder, double-click install-service.bat and click Yes. It shows your CECI password: save it."})
		case o.OS == "windows":
			steps = append(steps, nextStep{Text: "In the CECI folder, double-click start.bat. Keep its window open."})
		default:
			steps = append(steps, nextStep{Text: "In the CECI folder, start it.", Command: "./start.sh", There: true})
		}
	}
	return append(steps, nextStep{Text: "Open CECI and sign in as " + o.Admin + ". " + login, Link: o.URL()})
}
