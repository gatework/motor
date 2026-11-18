package system

import (
	"context"
	"fmt"
	"runtime"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
)

// HostInfo is a snapshot of the machine the API runs on.
type HostInfo struct {
	Hostname   string    `json:"hostname"`
	OS         string    `json:"os"`
	Platform   string    `json:"platform"`
	Kernel     string    `json:"kernel"`
	Uptime     uint64    `json:"uptimeSeconds"`
	CPUCores   int       `json:"cpuCores"`
	CPUPercent float64   `json:"cpuPercent"`
	Load1      float64   `json:"load1"`
	Load5      float64   `json:"load5"`
	Load15     float64   `json:"load15"`
	MemTotal   uint64    `json:"memTotal"`
	MemUsed    uint64    `json:"memUsed"`
	DiskTotal  uint64    `json:"diskTotal"`
	DiskUsed   uint64    `json:"diskUsed"`
	GoVersion  string    `json:"goVersion"`
	Goroutines int       `json:"goroutines"`
	HeapAlloc  uint64    `json:"heapAlloc"`
	SampledAt  time.Time `json:"sampledAt"`
}

// Host samples the local machine.
type Host struct {
	diskPath string
}

// NewHost returns a sampler that reports disk usage for diskPath.
func NewHost(diskPath string) *Host {
	return &Host{diskPath: diskPath}
}

// Sample collects a snapshot. CPU usage is measured over 200ms.
func (h *Host) Sample(ctx context.Context) (HostInfo, error) {
	hi, err := host.InfoWithContext(ctx)
	if err != nil {
		return HostInfo{}, fmt.Errorf("system: host info: %w", err)
	}
	vm, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		return HostInfo{}, fmt.Errorf("system: memory: %w", err)
	}
	du, err := disk.UsageWithContext(ctx, h.diskPath)
	if err != nil {
		return HostInfo{}, fmt.Errorf("system: disk: %w", err)
	}
	pct, err := cpu.PercentWithContext(ctx, 200*time.Millisecond, false)
	if err != nil {
		return HostInfo{}, fmt.Errorf("system: cpu: %w", err)
	}
	info := HostInfo{
		Hostname: hi.Hostname, OS: hi.OS, Platform: hi.Platform + " " + hi.PlatformVersion,
		Kernel: hi.KernelVersion, Uptime: hi.Uptime, CPUCores: runtime.NumCPU(),
		MemTotal: vm.Total, MemUsed: vm.Used, DiskTotal: du.Total, DiskUsed: du.Used,
		GoVersion: runtime.Version(), Goroutines: runtime.NumGoroutine(), SampledAt: time.Now(),
	}
	if len(pct) > 0 {
		info.CPUPercent = pct[0]
	}
	// Load averages do not exist on every platform; leave them zero there.
	if avg, err := load.AvgWithContext(ctx); err == nil {
		info.Load1, info.Load5, info.Load15 = avg.Load1, avg.Load5, avg.Load15
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	info.HeapAlloc = ms.HeapAlloc
	return info, nil
}
