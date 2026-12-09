package main

import "testing"

func TestEncodePowerShell(t *testing.T) {
	// Reference value: [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'é'"))
	if got, want := encodePowerShell("Write-Output 'é'"), "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAOkAJwA="; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
