# hwfleet-biosmap

BIOS setup varstore maps. A map names specific bytes of specific varstores for
one exact DMI product and BIOS version, each setting carrying the BIOS
versions it was cross-checked on (`verified_on`).

Semantics (design §3): a setting not verified on the running BIOS reports as
unmapped bytes, never as a named value. Missing or size-mismatched stores are
unreadable, never clean. Volatile or unexplained bytes go on a reasoned ignore
list with a recorded cause.

Pure domain logic; map data arrives through `hwfleet-formats`.
`#![forbid(unsafe_code)]`. Part of the AGPL-3.0-only `hwfleet` workspace.
