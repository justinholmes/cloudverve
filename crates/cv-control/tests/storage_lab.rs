#![cfg(target_os = "linux")]

// Lab-only qualification: `verify` and CI skip `lab::` the same way they skip `linux_`/`kernel_`.
mod lab {
    use std::{
        collections::{BTreeMap, BTreeSet},
        env,
        fs::{File, OpenOptions},
        io::{BufRead, BufReader},
        path::PathBuf,
        process::{Command, Stdio},
    };

    use serde::{de::DeserializeOwned, Deserialize};
    use serde_json::Value;

    const ZONAL: &[(&str, &str)] = &[
        ("two-diskful", "nvme-tcp"),
        ("two-diskful", "drbd-diskless"),
        ("three-diskful", "nvme-tcp"),
        ("three-diskful", "drbd-diskless"),
    ];
    const LOCAL: (&str, &str) = ("single", "nvme-tcp");
    const TIEBREAKER_REJOIN: &str = "rejoin-tiebreaker-after-degraded-writes";
    const PARTITION_HEALED: &str = "heal-toward-current-member";

    #[derive(Clone, Copy)]
    enum WriterRequirement {
        Transitions(usize),
        KeepIncumbent,
        AfterHealing,
    }

    struct Lab {
        driver: PathBuf,
        output: PathBuf,
        running: bool,
        faults: Vec<(&'static str, WriterRequirement)>,
    }

    impl Lab {
        fn start(scenario: &str, (layout, method): (&str, &str)) -> Self {
            let driver = PathBuf::from(env::var_os("CV_STORAGE_LAB_DRIVER").expect(
            "Set CV_STORAGE_LAB_DRIVER to the Linux lab driver documented in block-storage-qualification.md",
        ));
            assert!(driver.is_absolute(), "Use an absolute lab driver path");
            let root = env::var_os("CV_STORAGE_LAB_RESULTS").expect(
                "Set CV_STORAGE_LAB_RESULTS to persistent storage outside the fault domain",
            );
            let lab = Self {
                driver,
                output: tempfile::Builder::new()
                    .prefix(&format!("{scenario}-{layout}-{method}-"))
                    .tempdir_in(root)
                    .expect("create lab results")
                    .keep(),
                running: true,
                faults: Vec::new(),
            };
            let profile: Profile = lab.run(&["start", scenario, layout, method]);
            assert_eq!(profile.layout, layout);
            assert_eq!(profile.method, method);
            assert!(
                !profile.kernel.is_empty() && !profile.host.is_empty() && !profile.media.is_empty()
            );
            assert!(layout == "single" || profile.authenticated_drbd);
            assert!(profile.service_identity);
            lab
        }

        fn command(&self, args: &[&str]) -> Command {
            let mut command = Command::new("timeout");
            command
                .args(["--kill-after=5s", "20m"])
                .arg(&self.driver)
                .arg(self.output.as_path())
                .args(args)
                .stdin(Stdio::null());
            command
        }

        fn run<T: DeserializeOwned>(&self, args: &[&str]) -> T {
            let output = self.command(args).output().expect("run lab command");
            assert!(
                output.status.success(),
                "lab command {args:?} failed with {}",
                output.status
            );
            serde_json::from_slice(&output.stdout).expect("lab command returned invalid evidence")
        }

        fn step(&self, name: &str, expected: &[(&str, Value)]) -> BTreeMap<String, Value> {
            let observed: BTreeMap<String, Value> = self.run(&["step", name]);
            for (key, value) in expected {
                assert_eq!(observed.get(*key), Some(value), "{name} / {key}");
            }
            observed
        }

        fn fault(&mut self, name: &'static str, transitions: usize, expected: &[(&str, Value)]) {
            self.step(name, expected);
            self.faults
                .push((name, WriterRequirement::Transitions(transitions)));
        }

        fn partition_fault(&mut self, name: &'static str, expected: &[(&str, Value)]) {
            let observed = self.step(name, expected);
            let measured = |key: &str| {
                observed
                    .get(key)
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| panic!("{name} did not report {key}"))
            };
            let requirement = if measured("incumbent-has-quorum") {
                WriterRequirement::KeepIncumbent
            } else {
                // A stale or nonquorate candidate cannot take over. Wait for recovery.
                WriterRequirement::Transitions(usize::from(measured(
                    "candidate-current-and-quorate",
                )))
            };
            self.faults.push((name, requirement));
        }

        fn heal_partition(&mut self) {
            // The driver logs a fault marker when healing is verified, before a post-heal handoff.
            self.step(PARTITION_HEALED, &[("verified-source", true.into())]);
            self.faults
                .push((PARTITION_HEALED, WriterRequirement::AfterHealing));
        }

        fn load(&self) {
            self.step(
                "start-competing-fio-writers",
                &[
                    ("block_bytes", 4096.into()),
                    ("verify", "crc32c".into()),
                    ("direct", true.into()),
                ],
            );
        }

        fn verify_ledger(&self) {
            let stopped: Stop = self.run(&["stop-writers"]);
            assert!(stopped.transport_timeout_ms > 0);
            assert!(stopped.events > 0);
            let ledger = OpenOptions::new()
                .read(true)
                .open(self.output.join("ledger.jsonl"))
                .expect("read external ledger");
            let entries = BufReader::new(ledger).lines().map(|line| {
                serde_json::from_str(&line.expect("read ledger entry"))
                    .expect("decode ledger entry")
            });
            let durable = verify_events(entries, stopped, &self.faults);

            // The observer reads each acknowledged offset again through the recovered
            // controller attachment and validates the original fio checksum and pattern.
            let reads: Vec<VerifiedBlock> = self.run(&["read-acked-blocks"]);
            let mut recovered = BTreeMap::new();
            for read in reads {
                assert!(read.fio_error == 0 && read.bytes == 4096);
                assert!(recovered.insert(read.offset, read.pattern).is_none());
            }
            assert_eq!(
                recovered, durable,
                "durable acknowledgements missing or changed"
            );
        }

        fn finish(mut self) {
            let cleaned: bool = self.run(&["cleanup"]);
            assert!(cleaned);
            self.running = false;
            eprintln!("Qualification evidence {}", self.output.as_path().display());
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            if self.running {
                let _ = self
                    .command(&["cleanup"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                eprintln!("Qualification evidence {}", self.output.display());
            }
        }
    }

    #[derive(Deserialize)]
    struct Profile {
        layout: String,
        method: String,
        kernel: String,
        host: String,
        media: String,
        authenticated_drbd: bool,
        service_identity: bool,
    }

    #[derive(Deserialize)]
    struct Stop {
        events: u64,
        transport_timeout_ms: u64,
    }

    #[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
    struct Writer {
        attachment_generation: u64,
        primary_epoch: u64,
        endpoint: String,
    }

    #[derive(Deserialize)]
    struct Entry {
        sequence: u64,
        monotonic_ns: u64,
        #[serde(flatten)]
        kind: Event,
    }

    #[derive(Deserialize)]
    #[serde(tag = "event", rename_all = "kebab-case")]
    enum Event {
        Fault {
            name: String,
        },
        Promote {
            writer: Writer,
        },
        Fence {
            writer: Writer,
        },
        Submit {
            writer: Writer,
            offset: u64,
            pattern: String,
        },
        Complete {
            offset: u64,
            result: Completion,
            fua: bool,
        },
        Flush {
            writer: Writer,
            offsets: Vec<u64>,
        },
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum Completion {
        Success,
        IoError,
        Disconnected,
        Timeout,
    }

    #[derive(Deserialize)]
    struct VerifiedBlock {
        offset: u64,
        pattern: String,
        fio_error: u32,
        bytes: u32,
    }

    struct Write {
        writer: Writer,
        pattern: String,
        submitted_sequence: u64,
        submitted_ns: u64,
        completed: bool,
        successful: bool,
        submitted_after_fence: bool,
    }

    #[derive(Default)]
    struct TransitionEvidence {
        competing: Option<BTreeSet<Writer>>,
        retired: BTreeSet<Writer>,
        promoted: BTreeSet<Writer>,
        successful: BTreeSet<Writer>,
        rejected: BTreeSet<Writer>,
    }

    impl TransitionEvidence {
        fn verify(
            &self,
            (fault, requirement): (&str, WriterRequirement),
            new_durable_acknowledgement: bool,
        ) {
            match requirement {
                WriterRequirement::Transitions(minimum) => assert!(
                    self.retired.len() >= minimum,
                    "missing writer transition for fault {fault}"
                ),
                WriterRequirement::KeepIncumbent => {
                    assert!(
                        self.retired.is_empty(),
                        "incumbent lost write authority during fault {fault}"
                    );
                    assert!(
                        new_durable_acknowledgement,
                        "no durable acknowledgement from the incumbent during fault {fault}"
                    );
                }
                WriterRequirement::AfterHealing => {}
            }
            assert!(
                self.competing.is_none(),
                "no promotion after the final fence"
            );
            assert!(
                self.promoted.is_subset(&self.successful),
                "no successful replacement I/O for fault {fault}"
            );
            assert!(
                self.retired.is_subset(&self.rejected),
                "retired writer did not reject a post-fence submission for fault {fault}"
            );
        }
    }

    fn verify_events(
        entries: impl IntoIterator<Item = Entry>,
        stopped: Stop,
        expected_faults: &[(&str, WriterRequirement)],
    ) -> BTreeMap<u64, String> {
        assert!(!expected_faults.is_empty(), "no covered fault specified");
        let mut last = 0;
        let mut count = 0;
        let mut active = None;
        let mut fenced = BTreeSet::new();
        let mut writes: BTreeMap<u64, Write> = BTreeMap::new();
        let mut durable = BTreeMap::new();
        let mut fault_count = 0;
        let mut last_fault = 0;
        let mut last_transition = 0;
        let mut last_durable = 0;
        let mut evidence = TransitionEvidence::default();
        let mut fault = (
            "before the first injection",
            WriterRequirement::Transitions(0),
        );
        for entry in entries {
            count += 1;
            assert_eq!(entry.sequence, count, "ledger lost or reordered entries");
            assert!(entry.monotonic_ns >= last);
            last = entry.monotonic_ns;
            match entry.kind {
                Event::Fault { name } => {
                    let expected = expected_faults.get(fault_count).copied();
                    assert_eq!(
                        Some(name.as_str()),
                        expected.map(|(name, _)| name),
                        "missing or unexpected fault marker"
                    );
                    let new_durable_acknowledgement = last_durable > last_fault;
                    evidence.verify(fault, new_durable_acknowledgement);
                    fault = expected.expect("matched expected fault");
                    if !matches!(fault.1, WriterRequirement::AfterHealing) {
                        assert!(
                            new_durable_acknowledgement,
                            "no new durable acknowledgement before fault {name}"
                        );
                        last_fault = count;
                        last_transition = count;
                    }
                    fault_count += 1;
                    evidence = TransitionEvidence::default();
                }
                Event::Promote { writer } => {
                    assert!(writer.attachment_generation > 0 && writer.primary_epoch > 0);
                    assert!(!fenced.contains(&writer));
                    if let Some(candidates) = evidence.competing.take() {
                        assert!(
                            candidates.contains(&writer),
                            "no competing replacement I/O across the fence"
                        );
                        evidence.promoted.insert(writer.clone());
                    }
                    assert!(
                        active.replace(writer).is_none(),
                        "overlapping write authority"
                    );
                }
                Event::Fence { writer } => {
                    assert_eq!(active.take().as_ref(), Some(&writer));
                    last_durable = 0;
                    let in_flight: BTreeSet<_> = writes
                        .values()
                        .filter(|write| {
                            !write.completed && write.submitted_sequence > last_transition
                        })
                        .map(|write| write.writer.clone())
                        .collect();
                    assert!(
                        in_flight.contains(&writer),
                        "no incumbent I/O in flight at the fence"
                    );
                    assert!(fenced.insert(writer.clone()));
                    evidence.retired.insert(writer);
                    evidence.competing = Some(in_flight);
                    last_transition = count;
                }
                Event::Submit {
                    writer,
                    offset,
                    pattern,
                } => {
                    assert!(offset.is_multiple_of(4096));
                    assert!(!pattern.is_empty());
                    let write = Write {
                        submitted_after_fence: fenced.contains(&writer),
                        writer,
                        pattern,
                        submitted_sequence: count,
                        submitted_ns: last,
                        completed: false,
                        successful: false,
                    };
                    assert!(writes.insert(offset, write).is_none(), "offset reused");
                }
                Event::Complete {
                    offset,
                    result,
                    fua,
                } => {
                    let write = writes
                        .get_mut(&offset)
                        .expect("completion without submission");
                    assert!(!write.completed);
                    write.completed = true;
                    if matches!(result, Completion::Success) {
                        assert_eq!(
                            active.as_ref(),
                            Some(&write.writer),
                            "successful I/O without write authority"
                        );
                        assert!(
                            !fenced.contains(&write.writer),
                            "successful old-writer I/O after fence"
                        );
                        write.successful = true;
                        evidence.successful.insert(write.writer.clone());
                        if fua {
                            durable.insert(offset, write.pattern.clone());
                            last_durable = count;
                        }
                    } else {
                        let elapsed = last - write.submitted_ns;
                        assert!(
                            elapsed <= stopped.transport_timeout_ms.saturating_mul(1_000_000),
                            "unbounded I/O error"
                        );
                        if write.submitted_after_fence
                            && write.submitted_sequence > last_fault
                            && matches!(result, Completion::IoError | Completion::Disconnected)
                        {
                            evidence.rejected.insert(write.writer.clone());
                        }
                    }
                }
                Event::Flush { writer, offsets } => {
                    assert_eq!(active.as_ref(), Some(&writer));
                    assert!(!offsets.is_empty());
                    for offset in offsets {
                        let write = writes
                            .get(&offset)
                            .expect("flushed offset was never written");
                        assert!(write.successful && write.writer == writer);
                        if durable.insert(offset, write.pattern.clone()).is_none() {
                            last_durable = count;
                        }
                    }
                }
            }
        }
        assert_eq!(count, stopped.events);
        assert_eq!(fault_count, expected_faults.len(), "missing fault marker");
        assert!(
            writes.values().all(|write| write.completed),
            "unresolved I/O"
        );
        evidence.verify(fault, last_durable > last_fault);
        durable
    }

    mod ledger_tests {
        use super::*;

        const PARTITION: &str = "asymmetric-partition";
        const QUORATE_PARTITION: &[(&str, WriterRequirement)] = &[
            (PARTITION, WriterRequirement::KeepIncumbent),
            (TIEBREAKER_REJOIN, WriterRequirement::KeepIncumbent),
            (PARTITION_HEALED, WriterRequirement::AfterHealing),
        ];

        fn writer(epoch: u64) -> Writer {
            Writer {
                attachment_generation: 1,
                primary_epoch: epoch,
                endpoint: format!("path-{epoch}"),
            }
        }

        fn submit(writer: &Writer, block: u64) -> Event {
            Event::Submit {
                writer: writer.clone(),
                offset: block * 4096,
                pattern: format!("block-{block}"),
            }
        }

        fn complete(block: u64, result: Completion, fua: bool) -> Event {
            Event::Complete {
                offset: block * 4096,
                result,
                fua,
            }
        }

        fn history() -> Vec<Event> {
            let old = writer(1);
            let new = writer(2);
            vec![
                Event::Promote {
                    writer: old.clone(),
                },
                submit(&old, 0),
                complete(0, Completion::Success, false),
                Event::Flush {
                    writer: old.clone(),
                    offsets: vec![0],
                },
                Event::Fault {
                    name: "primary-loss".into(),
                },
                submit(&old, 1),
                submit(&new, 2),
                Event::Fence {
                    writer: old.clone(),
                },
                complete(1, Completion::IoError, false),
                Event::Promote { writer: new },
                complete(2, Completion::Success, true),
                submit(&old, 3),
                complete(3, Completion::Disconnected, false),
                Event::Fault {
                    name: "controller-restart".into(),
                },
            ]
        }

        fn check(events: Vec<Event>) -> BTreeMap<u64, String> {
            check_transitions(events, 1)
        }

        fn check_transitions(
            events: Vec<Event>,
            minimum_transitions: usize,
        ) -> BTreeMap<u64, String> {
            check_faults(
                events,
                &[
                    ("primary-loss", WriterRequirement::Transitions(1)),
                    (
                        "controller-restart",
                        WriterRequirement::Transitions(minimum_transitions - 1),
                    ),
                ],
            )
        }

        fn check_faults(
            events: Vec<Event>,
            expected_faults: &[(&str, WriterRequirement)],
        ) -> BTreeMap<u64, String> {
            let stopped = Stop {
                events: events.len() as u64,
                transport_timeout_ms: 1,
            };
            let entries = events.into_iter().enumerate().map(|(index, kind)| Entry {
                sequence: index as u64 + 1,
                monotonic_ns: index as u64 + 1,
                kind,
            });
            verify_events(entries, stopped, expected_faults)
        }

        fn partition_history() -> Vec<Event> {
            let incumbent = writer(1);
            vec![
                Event::Promote {
                    writer: incumbent.clone(),
                },
                submit(&incumbent, 0),
                complete(0, Completion::Success, true),
                Event::Fault {
                    name: PARTITION.into(),
                },
                submit(&incumbent, 1),
                complete(1, Completion::Success, true),
                Event::Fault {
                    name: TIEBREAKER_REJOIN.into(),
                },
                submit(&incumbent, 2),
                complete(2, Completion::Success, false),
                Event::Flush {
                    writer: incumbent,
                    offsets: vec![8192],
                },
                Event::Fault {
                    name: PARTITION_HEALED.into(),
                },
            ]
        }

        fn partition_handoff() -> [Event; 8] {
            let incumbent = writer(1);
            let replacement = writer(2);
            [
                submit(&incumbent, 3),
                submit(&replacement, 4),
                Event::Fence {
                    writer: incumbent.clone(),
                },
                complete(3, Completion::IoError, false),
                Event::Promote {
                    writer: replacement,
                },
                complete(4, Completion::Success, true),
                submit(&incumbent, 5),
                complete(5, Completion::Disconnected, false),
            ]
        }

        #[test]
        fn accepts_incumbent_writes_through_partition_with_a_handoff_after_healing() {
            let mut events = partition_history();
            let healed = events.pop().expect("healing marker");
            let mut handoff = partition_handoff().into_iter();
            events.extend(handoff.by_ref().take(2));
            events.push(healed);
            events.extend(handoff);
            assert_eq!(check_faults(events, QUORATE_PARTITION).len(), 4);
        }

        #[test]
        fn accepts_incumbent_writes_through_partition_without_a_handoff() {
            assert_eq!(
                check_faults(partition_history(), QUORATE_PARTITION).len(),
                3
            );
        }

        #[test]
        #[should_panic(expected = "overlapping write authority")]
        fn rejects_two_writers_during_partition() {
            let mut events = partition_history();
            events.insert(5, Event::Promote { writer: writer(2) });
            check_faults(events, QUORATE_PARTITION);
        }

        #[test]
        #[should_panic(expected = "missing writer transition for fault rejoin-tiebreaker")]
        fn rejects_handoff_after_the_interval_that_requires_takeover() {
            let mut events = partition_history();
            events.extend(partition_handoff());
            let mut faults = QUORATE_PARTITION.to_vec();
            faults[1].1 = WriterRequirement::Transitions(1);
            check_faults(events, &faults);
        }

        #[test]
        #[should_panic(expected = "no durable acknowledgement from the incumbent")]
        fn rejects_a_quorate_incumbent_without_durable_writes_during_partition() {
            let mut events = partition_history();
            events.remove(9);
            check_faults(events, QUORATE_PARTITION);
        }

        #[test]
        #[should_panic(expected = "incumbent lost write authority during fault")]
        fn rejects_even_a_fenced_handoff_while_incumbent_retains_quorum() {
            let mut events = partition_history();
            let healed = events.pop().expect("healing marker");
            events.extend(partition_handoff());
            events.push(healed);
            check_faults(events, QUORATE_PARTITION);
        }

        #[test]
        #[should_panic(expected = "retired writer did not reject a post-fence submission")]
        fn rejects_a_handoff_after_healing_without_retired_writer_evidence() {
            let mut events = partition_history();
            events.extend(partition_handoff().into_iter().take(6));
            check_faults(events, QUORATE_PARTITION);
        }

        #[test]
        fn accepts_flush_and_fua_before_successive_faults() {
            assert_eq!(
                check(history()),
                [(0, "block-0".into()), (8192, "block-2".into())].into()
            );
        }

        #[test]
        fn accepts_competing_writers_and_rejections_across_two_transitions() {
            let mut events = history();
            let old = writer(2);
            let new = writer(3);
            events.extend([
                submit(&old, 4),
                submit(&new, 5),
                Event::Fence {
                    writer: old.clone(),
                },
                complete(4, Completion::IoError, false),
                Event::Promote { writer: new },
                complete(5, Completion::Success, true),
                submit(&old, 6),
                complete(6, Completion::IoError, false),
            ]);
            assert_eq!(check_transitions(events, 2).len(), 3);
        }

        #[test]
        #[should_panic(expected = "missing writer transition")]
        fn rejects_a_history_that_omits_a_required_transition() {
            check_transitions(history(), 2);
        }

        #[test]
        #[should_panic(expected = "missing writer transition for fault primary-loss")]
        fn rejects_an_unrelated_handoff_before_primary_loss() {
            let mut events = history();
            let fault = events.remove(4);
            events.insert(12, fault);
            let new = writer(2);
            events.splice(
                13..13,
                [submit(&new, 4), complete(4, Completion::Success, true)],
            );
            check(events);
        }

        #[test]
        #[should_panic(expected = "retired writer did not reject a post-fence submission")]
        fn rejects_retirement_evidence_completed_during_the_next_fault() {
            let mut events = history();
            events.swap(12, 13);
            check(events);
        }

        #[test]
        #[should_panic(expected = "no competing replacement I/O across the fence")]
        fn rejects_competition_submitted_before_the_fault_interval() {
            let mut events = history();
            let candidate = events.remove(6);
            events.insert(4, candidate);
            check(events);
        }

        #[test]
        #[should_panic(expected = "no new durable acknowledgement before fault primary-loss")]
        fn rejects_durable_acknowledgements_from_a_previous_writer() {
            let mut events = history();
            let fault = events.remove(4);
            events[9] = complete(2, Completion::Success, false);
            events.insert(12, fault);
            let new = writer(2);
            events.splice(
                13..13,
                [submit(&new, 4), complete(4, Completion::Success, true)],
            );
            check(events);
        }

        #[test]
        #[should_panic(expected = "no new durable acknowledgement before fault primary-loss")]
        fn rejects_durability_only_after_recovery() {
            let mut events = history();
            events.remove(3);
            check(events);
        }

        #[test]
        #[should_panic(expected = "no new durable acknowledgement before fault controller-restart")]
        fn rejects_second_fault_without_a_durable_write_since_the_first() {
            let mut events = history();
            events[10] = complete(2, Completion::Success, false);
            check(events);
        }

        #[test]
        #[should_panic(expected = "missing fault marker")]
        fn rejects_a_history_that_omits_a_covered_fault() {
            let mut events = history();
            events.pop();
            check(events);
        }

        #[test]
        #[should_panic(expected = "no competing replacement I/O across the fence")]
        fn rejects_replacement_io_submitted_after_the_fence() {
            let mut events = history();
            let submit = events.remove(6);
            events.insert(9, submit);
            check(events);
        }

        #[test]
        #[should_panic(expected = "retired writer did not reject a post-fence submission")]
        fn rejects_errors_for_submissions_made_only_before_fencing() {
            let mut events = history();
            let submit = events.remove(11);
            let complete = events.remove(11);
            events.splice(5..5, [submit, complete]);
            check(events);
        }

        #[test]
        #[should_panic(expected = "retired writer did not reject a post-fence submission")]
        fn rejects_a_post_fence_timeout_without_a_definitive_rejection() {
            let mut events = history();
            events[12] = complete(3, Completion::Timeout, false);
            check(events);
        }
    }

    fn matrix(
        scenario: &str,
        profiles: &[(&str, &str)],
        procedure: impl Fn(&mut Lab, (&str, &str)),
    ) {
        for &profile in profiles {
            let mut lab = Lab::start(scenario, profile);
            procedure(&mut lab, profile);
            lab.finish();
        }
    }

    #[test]
    #[ignore = "requires authenticated Linux storage lab and destructive disposable devices"]
    fn primary_kill_and_retired_member_return_preserve_acked_writes() {
        for fault in ["kill-primary-host", "stop-primary-drbd-resource"] {
            matrix(fault, ZONAL, |lab, _| {
                lab.load();
                lab.fault(fault, 1, &[("old-primary-unavailable", true.into())]);
                lab.step(
                    "takeover",
                    &[
                        ("committed-fence", true.into()),
                        ("candidate-quorum", true.into()),
                    ],
                );
                lab.fault(
                    "restart-controller-during-member-repair",
                    0,
                    &[("work-resumed", true.into())],
                );
                lab.step(
                    "return-retired-member",
                    &[
                        ("reconnect-excluded", true.into()),
                        ("serving", false.into()),
                    ],
                );
                lab.verify_ledger();
            });
        }
    }

    #[test]
    #[ignore = "requires authenticated Linux storage lab and destructive disposable devices"]
    fn snapshot_repair_keeps_degraded_and_protects_last_copy() {
        matrix("snapshot-repair", &ZONAL[..2], |lab, _| {
            let captured: BTreeMap<String, String> = lab.run(&["capture-snapshots"]);
            assert!(captured.len() >= 2 && captured.values().all(|digest| !digest.is_empty()));
            lab.step(
                "lose-member-and-resync-live-replica",
                &[("live-current", true.into())],
            );
            for corruption in ["delay-retained-copy", "corrupt-retained-copy"] {
                let degraded: SnapshotRepair = lab.run(&["step", corruption]);
                assert_eq!(degraded.disk, "degraded");
                assert_eq!(
                    degraded.snapshots.keys().collect::<Vec<_>>(),
                    captured.keys().collect::<Vec<_>>()
                );
                assert!(degraded.snapshots.values().all(|state| state == "degraded"));
                lab.step(
                    "try-delete-and-cleanup-last-copy",
                    &[
                        ("delete-denied", true.into()),
                        ("cleanup-denied", true.into()),
                    ],
                );
            }
            let repaired: SnapshotRepair = lab.run(&["step", "complete-retained-copy-repair"]);
            assert_eq!(repaired.disk, "full");
            assert_eq!(
                repaired.snapshots.keys().collect::<Vec<_>>(),
                captured.keys().collect::<Vec<_>>()
            );
            assert!(repaired.snapshots.values().all(|state| state == "full"));
            lab.step(
                "lose-other-original-member",
                &[("original-member-unavailable", true.into())],
            );
            let contents: BTreeMap<String, String> = lab.run(&["read-rebuilt-snapshots"]);
            assert_eq!(contents, captured);
        });
    }

    #[derive(Deserialize)]
    struct SnapshotRepair {
        disk: String,
        snapshots: BTreeMap<String, String>,
    }

    #[test]
    #[ignore = "requires authenticated Linux storage lab and destructive disposable devices"]
    fn partition_and_tiebreaker_rejoin_preserve_acked_writes() {
        for fault in [
            "isolate-primary",
            "isolate-tiebreaker",
            "isolate-control-fabric",
            "asymmetric-partition",
        ] {
            let profiles = if fault == "isolate-tiebreaker" {
                &ZONAL[..2]
            } else {
                ZONAL
            };
            matrix(fault, profiles, |lab, (layout, _)| {
                lab.load();
                lab.partition_fault(fault, &[("fault-confirmed", true.into())]);
                lab.step(
                    "observe-quorum-loss",
                    &[
                        ("io-error", true.into()),
                        ("stale-promotion-denied", true.into()),
                    ],
                );
                if layout == "two-diskful" {
                    lab.partition_fault(
                        TIEBREAKER_REJOIN,
                        &[("stale-side-writable", false.into())],
                    );
                }
                lab.step(
                    "test-divergent-generations",
                    &[("automatic-source-selection", false.into())],
                );
                lab.heal_partition();
                lab.verify_ledger();
            });
        }
    }

    #[test]
    #[ignore = "requires authenticated Linux storage lab and destructive disposable devices"]
    fn path_flap_and_compute_handoff_close_revoked_writers() {
        for &(layout, old) in ZONAL {
            for new in ["nvme-tcp", "drbd-diskless"] {
                matrix("compute-handoff", &[(layout, old)], |lab, _| {
                    lab.load();
                    lab.fault(
                        "flap-path",
                        0,
                        &[
                            ("namespace-unchanged", true.into()),
                            ("ana-correct", true.into()),
                            ("generation-unchanged", true.into()),
                        ],
                    );
                    lab.fault(
                        "lose-old-compute",
                        1,
                        &[("old-compute-unavailable", true.into())],
                    );
                    let result: BTreeMap<String, Value> = lab.run(&["handoff", new]);
                    assert_eq!(result.get("method"), Some(&new.into()));
                    assert_eq!(result.get("fenced-before-open"), Some(&true.into()));
                    let old_access = if old == "nvme-tcp" {
                        "old-session-closed"
                    } else {
                        "old-peer-reconnect-denied"
                    };
                    assert_eq!(result.get(old_access), Some(&true.into()));
                    lab.verify_ledger();
                });
            }
        }
    }

    #[test]
    #[ignore = "requires an aarch64 initiator and authenticated Linux storage lab"]
    fn aarch64_nvme_tcp_target_qualification() {
        matrix("aarch64-nvme-tcp", &ZONAL[..1], |lab, _| {
            lab.step(
                "qualify-aarch64-initiator",
                &[
                    ("architecture", "aarch64".into()),
                    ("discovery", true.into()),
                    ("authenticated-io", true.into()),
                    ("authenticated-reconnect", true.into()),
                    ("wrong-credentials-denied", true.into()),
                    ("substituted-target-denied", true.into()),
                    ("plaintext-to-tls-port-denied", true.into()),
                ],
            );
            lab.step(
                "select-profile-for-affected-zonal-node",
                &[("attachment-method", "drbd-diskless".into())],
            );
        });
    }

    #[test]
    #[ignore = "requires authenticated Linux storage lab and destructive disposable devices"]
    fn recovery_rejects_stale_epoch_across_two_primary_changes() {
        for fault in [
            "crash-after-intent",
            "crash-during-host-mutation",
            "crash-before-acknowledgement",
        ] {
            matrix(fault, ZONAL, |lab, (_, method)| {
                lab.load();
                let partial_nvmet = fault == "crash-during-host-mutation" && method == "nvme-tcp";
                lab.fault(
                    fault,
                    2,
                    &[
                        ("fault-confirmed", true.into()),
                        ("partial-nvmet", partial_nvmet.into()),
                    ],
                );
                for phase in ["first-primary-change", "second-primary-change"] {
                    lab.step(
                        phase,
                        &[
                            ("same-attachment", true.into()),
                            ("host-state-verified", true.into()),
                        ],
                    );
                    lab.step(
                        "replay-stale-command-and-proof",
                        &[
                            ("stale-open", false.into()),
                            ("stale-proof-accepted", false.into()),
                        ],
                    );
                }
                lab.fault(
                    "reboot-agent-host-and-replay",
                    0,
                    &[
                        ("stale-open", false.into()),
                        ("stale-proof-accepted", false.into()),
                    ],
                );
                lab.fault(
                    "interrupt-metastore",
                    0,
                    &[
                        ("new-access-blocked", true.into()),
                        ("existing-io-subject-to-quorum", true.into()),
                    ],
                );
                if method == "nvme-tcp" {
                    lab.step(
                        "verify-retained-nqn",
                        &[("identity-unchanged", true.into())],
                    );
                }
                lab.verify_ledger();
            });
        }
    }

    #[test]
    #[ignore = "requires Linux storage lab with disposable keys and a finite DEK cache"]
    fn kernel_disk_key_lifecycle_after_cache_expiry() {
        for version in ["disabled", "destroy-scheduled", "destroyed"] {
            matrix(version, ZONAL, |lab, _| {
                lab.step(
                    "rotate-wrapping-key",
                    &[("recorded-version-preserved", true.into())],
                );
                let expired: CacheExpiry = lab.run(&["expire-wrapping-version", version]);
                assert_eq!(expired.version, version);
                assert!(expired.ttl_ms > 0 && expired.ttl_ms <= 900_000);
                assert!(expired.waited_ms >= expired.ttl_ms);
                lab.step(
                    "check-key-consumers",
                    &[
                        ("existing-io", true.into()),
                        ("new-start-denied", true.into()),
                        ("attach-denied", true.into()),
                        ("clone-source-denied", true.into()),
                        ("staged-attach-fenced", true.into()),
                        ("stop-closed", true.into()),
                        ("detach-closed", true.into()),
                    ],
                );
            });
        }
        matrix("local-evaluation", &[LOCAL], |lab, _| {
            lab.step(
                "exercise-local-lifecycle",
                &[
                    ("production-rejects-local", true.into()),
                    ("retry-used-matching-luks-header", true.into()),
                    ("unexpected-header-quarantined", true.into()),
                    ("grown-online", true.into()),
                    ("checksummed-readback", true.into()),
                    ("removed-and-released", true.into()),
                ],
            );
        });
    }

    #[derive(Deserialize)]
    struct CacheExpiry {
        version: String,
        ttl_ms: u64,
        waited_ms: u64,
    }

    #[derive(Deserialize)]
    struct LimitSample {
        warmup_ms: u64,
        window_ms: u64,
        provisioned: f64,
        measured: f64,
    }

    fn qos(lab: &Lab) {
        for mode in ["vm", "non-vm"] {
            for load in ["4k-random", "large-sequential", "mixed"] {
                for phase in ["baseline", "online-change", "path-failover"] {
                    let sample: LimitSample = lab.run(&["measure-qos", mode, load, phase]);
                    assert!(
                        sample.warmup_ms > 0 && sample.window_ms > 0 && sample.provisioned > 0.0
                    );
                    assert!(
                        (sample.measured / sample.provisioned - 1.0).abs() <= 0.05,
                        "{mode} {load} {phase}: measured {} versus provisioned {}",
                        sample.measured,
                        sample.provisioned
                    );
                    eprintln!(
                        "{mode} {load} {phase} warm-up {} ms window {} ms measured {} of {}",
                        sample.warmup_ms, sample.window_ms, sample.measured, sample.provisioned
                    );
                }
            }
        }
    }

    #[test]
    #[ignore = "requires authenticated Linux storage lab and qualified VM and non-VM limiters"]
    fn kernel_vm_and_non_vm_qos_meet_binding_limit() {
        matrix("binding-qos", ZONAL, |lab, _| qos(lab));
    }

    #[derive(Deserialize)]
    struct Latency {
        block_bytes: u32,
        link_mbps: u32,
        io_count: u64,
        window_ms: u64,
        p50_ns: u64,
        p99_ns: u64,
        admission_iops: u64,
        admission_mbps: u64,
        measured_iops: u64,
        measured_mbps: u64,
    }

    #[test]
    #[ignore = "requires an authenticated two-diskful 10 GbE reference lab"]
    fn two_diskful_10gbe_4k_latency_report() {
        matrix("4k-latency", &ZONAL[..2], |lab, _| {
            for (direction, p50, p99) in
                [("read", 200_000, 1_000_000), ("write", 400_000, 2_000_000)]
            {
                let sample: Latency = lab.run(&["measure-4k", direction]);
                assert_eq!((sample.block_bytes, sample.link_mbps), (4096, 10_000));
                assert!(sample.window_ms > 0 && sample.io_count > 0);
                assert!(sample.p50_ns > 0 && sample.p99_ns >= sample.p50_ns);
                assert!(sample.admission_iops > 0 && sample.admission_iops <= sample.measured_iops);
                assert!(sample.admission_mbps > 0 && sample.admission_mbps <= sample.measured_mbps);
                eprintln!(
                    "{direction} p50 {} ns vs {p50} ns and p99 {} ns vs {p99} ns over {} ms",
                    sample.p50_ns, sample.p99_ns, sample.window_ms
                );
            }
            qos(lab);
            File::open(lab.output.as_path().join("fio-results.jsonl"))
                .expect("retain raw fio JSON");
        });
    }
}
