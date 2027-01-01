package server

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/hectorm/cardea/pkg/authkeys"
)

func FuzzAuthorizedKeysParse(f *testing.F) {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))

	// permitconnect formats
	f.Add(`permitconnect="user@127.0.0.1:22" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@[::1]:22" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="*@127.0.0.1/8:*" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user+host+22" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)

	// Option combinations
	f.Add(`permitconnect="user@host:22",permitopen="localhost:8080",permitlisten="localhost:9090" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",permitsocketopen="/var/run/docker.sock",permitsocketlisten="/tmp/agent.sock" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",start-time="20060102150405Z",expiry-time="26660102150405Z" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",time-window="dow:mon-fri hour:8-17 tz:Europe/Madrid" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",time-window="dow:mon-thu hour:8-17 tz:Europe/Madrid",time-window="dow:fri hour:8-14 tz:Europe/Madrid" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",time-window="hour:8-13/15-17 tz:Europe/Madrid" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",from="10.0.0.0/8" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",totp="alice" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",command="nologin" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",environment="FOO=bar" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",no-pty,no-port-forwarding,no-socket-forwarding,no-recording ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`restrict,permitconnect="user@host:22" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)

	// Preprocessor features
	f.Add("#define HOST 127.0.0.1\npermitconnect=\"user@HOST:22\" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==")
	f.Add("#define A A\nA")
	f.Add("#define A B\n#define B A\nA")
	f.Add("permitconnect=\"user@host:22\" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw== | ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==")
	f.Add("permitconnect=\"user@host:22\" no-pty ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw== | totp=\"alice\" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==")
	f.Add("permitconnect=\"user@host:22\" \\\necdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==")
	f.Add("# This is a comment\npermitconnect=\"user@host:22\" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==")
	f.Add("permitconnect=\"user@host:22\" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw== # inline comment")
	f.Add("# only comments")

	// Empty and whitespace
	f.Add("")
	f.Add("\n\n\n")
	f.Add("\r\n\r\n")

	// Malformed permitconnect
	f.Add(`permitconnect=""`)
	f.Add(`permitconnect="@:22"`)
	f.Add(`permitconnect="user@:22"`)
	f.Add(`permitconnect="@host:22"`)
	f.Add(`permitconnect="user@host:"`)

	// Malformed permitopen and permitlisten
	f.Add(`permitconnect="user@host:22",permitopen="" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",permitopen="noport" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",permitopen=":80" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",permitopen="host:" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",permitlisten="" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",permitlisten="noport" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",permitlisten=":8080" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",permitlisten="host:" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)

	// Malformed permitsocketopen and permitsocketlisten
	f.Add(`permitconnect="user@host:22",permitsocketopen="" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",permitsocketlisten="" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)

	// Malformed start-time and expiry-time
	f.Add(`start-time="invalid"`)
	f.Add(`start-time="99999999"`)
	f.Add(`expiry-time="invalid"`)
	f.Add(`expiry-time="99999999"`)

	// Malformed time-window
	f.Add(`time-window="",permitconnect="user@host:22"`)
	f.Add(`time-window="invalid",permitconnect="user@host:22"`)
	f.Add(`time-window="tz:Invalid/Zone",permitconnect="user@host:22"`)
	f.Add(`time-window="dow:fri-mon",permitconnect="user@host:22"`)
	f.Add(`time-window="hour:25",permitconnect="user@host:22"`)

	// Malformed totp
	f.Add(`permitconnect="user@host:22",totp="" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)

	// Malformed command
	f.Add(`permitconnect="user@host:22",command="" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)

	// Malformed environment
	f.Add(`permitconnect="user@host:22",environment="" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",environment="NOEQUALS" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",environment="=value" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",environment="BAD-NAME=value" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",environment="+" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)
	f.Add(`permitconnect="user@host:22",environment="-" ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAnMhUkQvtu5cPmzh2SDAWbxiNWOBTXkEK5A85g8dRIf8zUUKhtoD8+btUl0CAXv9sw==`)

	// Malformed key
	f.Add("permitconnect=\"user@host:22\" not-a-valid-key")

	// Oversized and binary input
	f.Add(strings.Repeat("A", 128))
	f.Add(strings.Repeat("A", 1024))
	f.Add("\x00\x00\x00")
	f.Add("permitconnect=\"\x00user@host:22\"")
	f.Add("permitconnect=\"user\x00@host:22\"")

	f.Fuzz(func(t *testing.T, content string) {
		result, _, err := authkeys.ParseFile([]byte(content))
		if err != nil {
			return
		}

		for key, optsList := range result {
			if key == "" {
				t.Error("empty map key")
			}

			for _, opts := range optsList {
				if len(opts.PermitConnects) == 0 {
					t.Error("PermitConnects is empty")
				}
				for _, pc := range opts.PermitConnects {
					if pc.User == "" || pc.Host == "" || pc.Port == "" {
						t.Errorf("PermitConnect has empty field: %+v", pc)
					}
				}

				for _, po := range opts.PermitOpens {
					if po.Host == "" || po.Port == "" {
						t.Errorf("PermitOpen has empty field: %+v", po)
					}
				}

				for _, pl := range opts.PermitListens {
					if pl.Host == "" || pl.Port == "" {
						t.Errorf("PermitListen has empty field: %+v", pl)
					}
				}

				for _, pso := range opts.PermitSocketOpens {
					if pso.Path == "" {
						t.Errorf("PermitSocketOpen has empty path: %+v", pso)
					}
				}

				for _, psl := range opts.PermitSocketListens {
					if psl.Path == "" {
						t.Errorf("PermitSocketListen has empty path: %+v", psl)
					}
				}

				for _, env := range opts.Environments {
					if env.Name == "" {
						t.Errorf("Environment has empty name: %+v", env)
					}
				}
			}
		}
	})
}
