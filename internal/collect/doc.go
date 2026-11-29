// Package collect defines the Collector interface and runs collectors to
// build a snapshot.
//
// Each collector gathers one area of the host (users, SSH, firewall and so
// on) and lives in its own subpackage. A collector that fails or lacks the
// permissions it needs reports that in its result instead of aborting the
// whole run, so a partial snapshot is still useful.
package collect
