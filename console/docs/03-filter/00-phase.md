# Phase 03: Filter

## Goal

The user sees each blocklist and each device, and acts on what the server allows today.

## Exit criteria

- [x] The blocklists page shows each source and its state, refreshes one, and accepts held content.
- [x] The user can turn blocking off for a time, and sees the time at which it turns on again.
- [x] The devices page shows each device, its name and its group.

## Features

1. `01-blocking-switch.md` - the switch in the top bar, with its durations and its countdown.
2. `02-blocklists.md` - sources, refresh one or all, accept. The design is a draft for the review
   of the maintainer.
3. `03-devices.md` - devices and groups, read-only until the server writes `clients.toml`. The
   design is a draft for the review of the maintainer.
