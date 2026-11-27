//go:build !windows

package agy

// Windows is the supported host for this fork. Unix callers must stop CLI sessions manually.
func RequireCLIStopped() error { return nil }
