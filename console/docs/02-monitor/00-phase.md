# Phase 02: Monitor

## Goal

The user sees on the first screen whether the server is healthy, and can find out what a device
asked and what was blocked.

## Exit criteria

- [x] The overview shows the health line, the query rate and the blocked share, and the top lists.
- [x] The query log reads page by page, filters by time and device, and draws the path of one
      answer.
- [x] The cache page browses entries and flushes them.
- [x] Polling stops while the tab is hidden, and the user can pause it.

## Features

1. `01-polling.md` - the hook that reads again while the tab is visible.
2. `02-overview.md` - the health line, the cards, the charts, the top lists (ADR-014).
3. `03-query-log.md` - the table, the filters, the path of one answer.
4. `04-cache.md` - browse and flush.
