package wireless

import (
	"context"
	"encoding/csv"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

// maxImportRows bounds one metadata import.
const maxImportRows = 10000

// Export kinds.
const (
	ExportAccessPoints = "aps"
	ExportRadios       = "radios"
	ExportBSSes        = "bsses"
	ExportClients      = "clients"
)

// Table is an export: a header and its rows.
type Table struct {
	Name   string
	Header []string
	Rows   [][]string
}

// Export returns every resource of kind of a controller that matches f.
// The AP export carries id and version, so it can be edited and imported.
func (s *Service) Export(ctx context.Context, id int64, kind string, f ResourceFilter) (Table, error) {
	switch kind {
	case ExportAccessPoints:
		rows, err := allResources[AccessPoint](ctx, s, id, apOrder, apFilter(f))
		return apTable(rows), err
	case ExportRadios:
		rows, err := allResources[Radio](ctx, s, id, radioOrder, radioFilter(f))
		return radioTable(rows), err
	case ExportBSSes:
		rows, err := allResources[BSS](ctx, s, id, bssOrder, bssFilter(f))
		return bssTable(rows), err
	case ExportClients:
		rows, err := allResources[Client](ctx, s, id, clientOrder, clientFilter(f))
		return clientTable(rows), err
	}
	return Table{}, ErrExportKind
}

// importColumns maps import header names, English or as exported, to
// fields.
var importColumns = map[string]string{
	"id": "id", "ID": "id", "version": "version", "版本": "version",
	"alias": "alias", "别名": "alias", "location": "location", "位置": "location",
	"owner": "owner", "负责人": "owner", "notes": "notes", "备注": "notes",
}

func apTable(rows []AccessPoint) Table {
	t := Table{Name: "wireless-aps", Header: []string{
		"ID", "版本", "名称", "AP编号", "型号", "序列号", "AP分组", "MAC", "管理IP", "状态", "在位",
		"客户端数", "别名", "位置", "负责人", "备注", "上联设备ID", "上联接口", "观测时间",
	}}
	for _, r := range rows {
		t.Rows = append(t.Rows, []string{
			id(r.ID), id(r.Version), r.Name, r.APID, r.Model, r.Serial, r.GroupName, r.MAC, r.ManagementIP,
			r.Status, strconv.FormatBool(r.Present), optInt64(r.ClientCount), r.Alias, r.Location, r.Owner,
			r.Notes, optInt64(r.NeighborDeviceID), r.NeighborInterface, r.ObservedAt.Format(time.RFC3339),
		})
	}
	return t
}

func radioTable(rows []Radio) Table {
	t := Table{Name: "wireless-radios", Header: []string{
		"AP", "射频", "频段", "管理状态", "运行状态", "协议", "信道", "信道宽度", "噪声(dBm)", "利用率(%)", "观测时间",
	}}
	for _, r := range rows {
		t.Rows = append(t.Rows, []string{
			r.APName, r.RadioID, r.Band, r.AdminStatus, r.Status, r.Protocol, optInt(r.Channel),
			optInt64(r.ChannelWidth), optFloat(r.NoiseDBm), optInt(r.Utilization), r.ObservedAt.Format(time.RFC3339),
		})
	}
	return t
}

func bssTable(rows []BSS) Table {
	t := Table{Name: "wireless-bsses", Header: []string{
		"AP", "射频", "BSSID", "SSID", "服务模板", "状态", "客户端数", "VLAN", "观测时间",
	}}
	for _, r := range rows {
		t.Rows = append(t.Rows, []string{
			r.APName, r.RadioID, r.BSSID, r.SSID, r.Profile, r.Status, optInt64(r.ClientCount), optInt(r.VLAN),
			r.ObservedAt.Format(time.RFC3339),
		})
	}
	return t
}

func clientTable(rows []Client) Table {
	t := Table{Name: "wireless-clients", Header: []string{
		"MAC", "IP", "IPv6", "用户名", "AP", "射频", "BSSID", "SSID", "频段", "信道", "协议", "安全", "认证方式",
		"状态", "VLAN", "信号(dBm)", "接收速率(Mbps)", "发送速率(Mbps)", "在线时长(秒)", "观测时间",
	}}
	for _, r := range rows {
		t.Rows = append(t.Rows, []string{
			r.MAC, r.IP, r.IPv6, r.Username, r.APName, r.RadioID, r.BSSID, r.SSID, r.Band, optInt(r.Channel),
			r.Protocol, r.Security, r.AuthMethod, r.Status, optInt(r.VLAN), optFloat(r.SignalDBm),
			optFloat(r.RxRateMbps), optFloat(r.TxRateMbps), optInt64(r.OnlineSeconds), r.ObservedAt.Format(time.RFC3339),
		})
	}
	return t
}

// importRows returns the rows of an import, from JSON rows or CSV content.
func importRows(in ImportInput) ([]ImportRow, error) {
	switch {
	case in.Content != "" && len(in.Rows) > 0:
		return nil, ErrImport.WithMessage("content 与 rows 只能提供一个")
	case len(in.Rows) > 0:
		return in.Rows, nil
	case in.Content == "":
		return nil, ErrImport.WithMessage("导入内容为空")
	}
	return parseCSV(in.Content)
}

// parseCSV reads metadata rows. id and version columns are required; a
// missing metadata column keeps the stored value. The apostrophe the export
// adds before formula characters is removed.
func parseCSV(content string) ([]ImportRow, error) {
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(content, "\ufeff")))
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, ErrImport.WithMessage("无法读取表头")
	}
	cols := map[string]int{}
	for i, h := range header {
		if f, ok := importColumns[strings.TrimSpace(h)]; ok {
			cols[f] = i
		}
	}
	if _, ok := cols["id"]; !ok {
		return nil, ErrImport.WithMessage("缺少 id 列")
	}
	if _, ok := cols["version"]; !ok {
		return nil, ErrImport.WithMessage("缺少 version 列")
	}
	var rows []ImportRow
	for line := 1; ; line++ {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, ErrImport.WithMessage("第 " + strconv.Itoa(line) + " 行格式错误")
		}
		if len(rows) == maxImportRows {
			return nil, ErrImport.WithMessage("超过 10000 行")
		}
		rows = append(rows, csvRow(rec, cols))
	}
	if len(rows) == 0 {
		return nil, ErrImport.WithMessage("没有数据行")
	}
	return rows, nil
}

func csvRow(rec []string, cols map[string]int) ImportRow {
	cell := func(f string) *string {
		i, ok := cols[f]
		if !ok || i >= len(rec) {
			return nil
		}
		v := rec[i]
		if len(v) > 1 && v[0] == '\'' && strings.ContainsRune("=+-@\t\r", rune(v[1])) {
			v = v[1:]
		}
		return &v
	}
	num := func(f string) int64 {
		p := cell(f)
		if p == nil {
			return 0
		}
		n, err := strconv.ParseInt(strings.TrimSpace(*p), 10, 64)
		if err != nil {
			return 0 // reported as ap_not_found or version_conflict
		}
		return n
	}
	return ImportRow{
		ID: num("id"), Version: num("version"),
		Alias: cell("alias"), Location: cell("location"), Owner: cell("owner"), Notes: cell("notes"),
	}
}

func id(v int64) string { return strconv.FormatInt(v, 10) }

func optInt(v *int) string {
	if v == nil {
		return ""
	}
	return strconv.Itoa(*v)
}

func optInt64(v *int64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatInt(*v, 10)
}

func optFloat(v *float64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatFloat(*v, 'f', -1, 64)
}
