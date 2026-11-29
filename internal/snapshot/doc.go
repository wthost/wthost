// Package snapshot defines the snapshot data model: everything wthost knows
// about a host at a point in time, plus reading and writing it as JSON.
//
// A snapshot is the only thing that collectors produce and the only thing
// that consumers such as the Markdown renderer and diff read. Keeping it as
// a stable, versioned file is what allows a snapshot taken on one machine to
// be rendered or compared later on another.
package snapshot
