# wthost

**What's on this host?** `wthost` is a single static binary that documents a
Linux machine in minutes: who has sudo, how SSH is configured, what the
firewall allows, which process listens on which port, which services and cron
jobs exist. It turns all of that into a readable report, and shows what
changed between two points in time.

> **Status:** early development. `wthost collect` writes a snapshot, but no
> collectors exist yet, so it has no sections. The planned feature set is
> listed so you know where the project is heading.

## Planned features

- `wthost doc` writes a Markdown report of the current host.
- `wthost diff old.json new.json` shows what changed between two snapshots.
- No dependencies and no agent: one static binary built only on the Go
  standard library.
- Works without root, too. Sections that need more privileges are marked as
  skipped, with the reason, instead of failing.

## How it works

```
host ──► collectors ──► snapshot.json ──┬──► doc   (readable report)
                                         └──► diff  (changes over time)
```

Collectors only gather facts and write them into a versioned snapshot file.
Everything else reads that snapshot, so a snapshot taken on a production
server can be rendered or compared later on your laptop.

## Collecting a snapshot

```sh
wthost collect -o snap.json
```

`-o` always creates the file with mode `0600`, and needs write permission on
its directory. An existing file is replaced, unless it is read-only. When run
with `sudo`, the file belongs to root, even if it replaces a file owned by you.

Without `-o` the snapshot goes to standard output, which must be redirected or
piped: `wthost` does not print JSON to a terminal. With `> snap.json` your
shell's umask decides the file mode.

## Building from source

Requires Go 1.26 or newer.

```sh
go build ./cmd/wthost
./wthost help
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
