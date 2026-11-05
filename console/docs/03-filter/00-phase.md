# Phase 03: Filter

## Goal

The user sees each blocklist and each device, and acts on what the server allows today. An
operator changes the blocklists, the rules and the settings of `blocking.toml`, and the devices and
the groups of `clients.toml`.

## Exit criteria

- [x] The blocklists page shows each source and its state, refreshes one, and accepts held content.
- [x] The user can turn blocking off for a time, and sees the time at which it turns on again.
- [x] The devices page shows each device, its name and its group.
- [x] An operator changes the blocklists, the rules and the settings of `blocking.toml`, after a
      review, and sees a conflict.
- [x] An operator adds, edits and removes devices and groups on the devices page, through a review,
      and the server writes `clients.toml`.

## Features

1. `01-blocking-switch.md` - the switch in the top bar, with its durations and its countdown.
2. `02-blocklists.md` - sources, refresh one or all, accept. The design is a draft for the review
   of the maintainer.
3. `03-devices.md` - devices and groups. An operator adds, edits and removes them, after a
   review, through `PATCH /api/clients` (ADR-062). The maintainer approved the design on
   2026-11-05.
4. `04-rules.md` - the blocked names, the allowed names and the patterns of `blocking.toml`.
5. `05-blocking-settings.md` - the single settings of `blocking.toml`, on the Blocking page of
   the Settings group.
