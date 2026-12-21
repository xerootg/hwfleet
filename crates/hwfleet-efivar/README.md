# hwfleet-efivar

efivarfs access with an injectable root path. Whole-file reads only: partial
reads report stale data on efivarfs, so every variable is read once, complete,
with the 4-byte attribute header stripped and size checked.

No serialization, no async; `#![forbid(unsafe_code)]`. Part of the
AGPL-3.0-only `hwfleet` workspace.
