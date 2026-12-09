# Linux storage qualification

Run the ignored tests from `storage_qualification.rs` with
`CV_STORAGE_QUALIFICATION_LAB` pointing to a lab fixture JSON. The in-tree
driver runs fio and reads live block sizes and counters. Use disposable disks
only. Grow and QoS fixtures both run writes.

The fixture has `grows`, `qos` and `recoveries` maps. The JSON field names follow the
Rust structs in `driver.rs`. Every command is an argument array. A device
contains a `device` path and an optional `runner` prefix, such as a command
that executes subsequent arguments on the guest. Leave the prefix empty for
devices on the test host.

- Provide a fresh grow fixture for each key `two-diskful/nvme-tcp`,
  `two-diskful/drbd-diskless`, `three-diskful/nvme-tcp`,
  `three-diskful/drbd-diskless` and `single/nvme-tcp`. The `begin` command
  starts a real Grow operation and returns at a controller checkpoint before
  the required paths converge. The `finish` command releases that checkpoint
  and waits for commit. Observe each enabled namespace from its initiator.
  The `applied_bytes` command reads the committed applied size.
- Provide `vm` and `non-vm` QoS fixtures using the actual rate-limited
  submission front ends. Each limit command applies online through the live
  storage control path and returns the typed limit receipt. The initial command
  restores the initial path and limits before each workload. Failover
  completes while retaining the updated limits. The `measure` command returns
  a live typed `MeasureQos` receipt. For non-VM runs, the `cgroup_io_max`
  command reads the qualified worker's kernel file and
  `cgroup_accounting_device` names the matching major/minor.
- Provide enough bandwidth and depth to saturate both provisioned caps. The
  driver uses direct 4 KiB random reads, 1 MiB writes and 64 KiB random 50/50
  traffic with 10 seconds of warm-up and a 30-second measurement window. The
  first workload binds on IOPS and the two larger workloads on byte rate.
- Provide a fresh recovery fixture for `two-diskful` and `three-diskful`.
  Both `old` and `recovered` identify the same disposable VM disk on the two
  compute hosts. The test writes a block at 1 MiB. Have `begin` commit the
  same-VM NVMe fence and pause at `Promote` or `Map` before the replacement
  export opens. Return the committed step as JSON. Have `fault` isolate the
  retained storage primary using the lab's qualified fence, then have `finish`
  resume the worker and return the `Finalize` step as JSON. The device runner
  must forward stdin to `dd` on the selected host or guest.
