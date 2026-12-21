# hwfleet-model

Pure fleet domain model: machine identity (never serials), typed versions,
capability levels and guards, and the fact vocabulary shared by collectors,
drift, metrics, and the API layer.

No Kubernetes, no serialization, no async, no I/O; `#![forbid(unsafe_code)]`.
Part of the AGPL-3.0-only `hwfleet` workspace.
