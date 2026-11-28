// Command scansummary prints a short English summary of a scan (status, findings by
// severity and report path) from a report.json. Used by `make analyze` (scripts/analyze.sh).
// It only reads files; it never writes (compatible with outfscheck).
package main
