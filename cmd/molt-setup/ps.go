package main

import (
	"encoding/base64"
	"encoding/binary"
	"unicode/utf16"
)

// encodePowerShell encodes a script for powershell.exe -EncodedCommand:
// base64 of its UTF-16LE bytes. Feeding a script on stdin ("-Command -") is
// not equivalent: PowerShell reads stdin like an interactive console and
// silently drops a multi-line block (a function body) left open at EOF.
func encodePowerShell(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}
