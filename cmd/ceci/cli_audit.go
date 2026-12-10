package main

import (
	"os"
	"os/user"

	"ceci/internal/audit"
)

// auditCLI builds an audit event for actions taken from the command line.
func auditCLI(action, resource string) audit.Event {
	who := "cli"
	if u, err := user.Current(); err == nil {
		who = "cli:" + u.Username
	}
	host, _ := os.Hostname()
	return audit.Event{Action: action, Resource: resource, ActorName: who, ActorKind: "system",
		AuthMethod: "local-cli", IP: host}
}
