// Package circuit manages leased lines and their Zabbix traffic.
//
// It is the reference module for motor's domains: read it before writing a
// new one. It shows the file layout (model, service, handler), explicit
// list filters, optimistic locking through version, mapping database
// errors to classified errors, a consumer-defined interface over an
// external system (Metrics), and a CSV export.
package circuit
