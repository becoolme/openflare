# Live queue and instance statistics

The controller reports optional facts from their existing owners. Older hosts and
SQL engines omit unsupported facts; consumers must preserve unknown values.
Upgrade the Control report schema before rolling out this Runtime version.

- Queue `deliveredCount` is the cumulative number of accepted message ACKs. The
  counter and deletion commit in the same SQLite transaction. Retries, dead
  letters, rejected leases and duplicate ACKs do not increment it. Reopening the
  database preserves it. Existing queues start counting at upgrade; deleted
  historical messages cannot be reconstructed.
- DO `activeInstances` counts distinct main SQLite stores open in the currently
  serving workerd PID, scoped to the worker and class. It measures storage-active
  instances, including idle open stores. It does not measure JavaScript object
  residency or concurrent requests. Duplicate descriptors, sidecars and old
  generations are excluded. Unsupported or unreadable procfs remains unknown.
- Workflow `workflowStates` reads committed `_cf_KV.ENGINE_STATUS` in a read-only
  SQLite snapshot without invoking the workflow. A live `INSTANCE_METADATA`
  entry is required. State 1 is running, 7 waiting, 5 completed and 3 errored;
  other valid engine states do not enter these buckets. The pinned V8 serializer
  uses wire version 15. Unsupported encoding or corruption fails collection
  rather than manufacturing zero counts.

Instance scan truncation leaves complete state counts unknown. Transport-only
list truncation preserves the total and previously collected facts. Container
cgroup metrics still require an actual gVisor/standaloneContainers environment.

`contract/definitions/runtime-live-metrics.v1.json` defines the codec vectors and
queue action sequences consumed by `of-host/tests/live_instance_metrics.rs` and
`of-sql/tests/queue_delivered_metrics.rs`. Additional tests exercise real SQLite
WAL snapshots, Linux descriptor lifecycles, ACK persistence failure, overflow and
report propagation. Control's `contract/metric-scenarios.v1.json` drives deployed
state transitions, worker generation changes and an of-sql restart against a
real workerd cell.
