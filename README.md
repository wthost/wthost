# wthost

**What's on this host?** `wthost` is a single static binary that documents a
Linux machine in minutes: who has sudo, how SSH is configured, what the
firewall allows, which process listens on which port, which services and cron
jobs exist. It turns all of that into a readable report, and shows what
changed between two points in time.

> **Status:** early development. Nothing below works yet. The planned
> feature set is listed so you know where the project is heading.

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

## Building from source

Requires Go 1.26 or newer.

```sh
go build ./cmd/wthost
./wthost help
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
