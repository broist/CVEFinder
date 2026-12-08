//go:build !windows && !linux

package main

import (
	"context"
	"runtime"
	"syscall"
)

func setLowPriority() { _ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10) }

func systemInfo() string { return runtime.GOOS }

func collectSystem(ctx context.Context, cfg *Config, inv *Inventory) {}
