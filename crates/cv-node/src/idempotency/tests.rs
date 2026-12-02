use std::{
    future::{pending, ready},
    io::Write,
};

use tokio::sync::oneshot;

use super::*;

fn scope() -> Scope {
    Scope {
        caller: "caller".into(),
        target: "target".into(),
        method: "test-method".into(),
    }
}

#[tokio::test]
async fn identical_retries_coalesce_even_after_request_cancellation() {
    let dir = tempfile::tempdir().unwrap();
    let journal_path = dir.path().join("journal");
    let idem = Arc::new(Idempotency::open(&journal_path, 16).unwrap());
    assert_eq!(
        Idempotency::<i32>::open(&journal_path, 16)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    let (started, in_progress) = oneshot::channel();
    let (finish, finished) = oneshot::channel();
    let first = tokio::spawn({
        let idem = idem.clone();
        async move {
            idem.execute(scope(), "key", b"args", pending, || async move {
                started.send(()).unwrap();
                finished.await.unwrap();
                Execution::Completed(Ok(42))
            })
            .await
        }
    });
    in_progress.await.unwrap();
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());

    let duplicate = idem.execute(scope(), "key", b"args", pending, || async {
        panic!("duplicate command executed")
    });
    tokio::pin!(duplicate);
    tokio::select! {
        biased;
        _ = &mut duplicate => panic!("retry completed before the original command"),
        () = ready(()) => {}
    }
    let conflict = idem
        .execute(scope(), "key", b"different", pending, pending)
        .await
        .unwrap_err();
    assert_eq!(conflict.code(), Code::AlreadyExists);

    finish.send(()).unwrap();
    assert_eq!(duplicate.await.unwrap(), 42);
    assert_eq!(
        idem.execute(scope(), "key", b"args", pending, pending)
            .await
            .unwrap(),
        42
    );
}

#[tokio::test]
async fn pending_side_effect_is_reconciled_after_restart_without_repeating() {
    let dir = tempfile::tempdir().unwrap();
    let journal_path = dir.path().join("journal");
    let effect_path = dir.path().join("side-effect");
    let idem = Idempotency::<u32>::open(&journal_path, 16).unwrap();
    let error = idem
        .execute(scope(), "key", b"args", pending, {
            let (effect_path, journal_path) = (effect_path.clone(), journal_path.clone());
            move || async move {
                let persisted: Vec<(Key, Record<u32>)> =
                    serde_json::from_reader(File::open(journal_path).unwrap()).unwrap();
                assert!(matches!(
                    persisted.as_slice(),
                    [(
                        _,
                        Record {
                            outcome: Outcome::Pending,
                            ..
                        }
                    )]
                ));
                let mut effect = File::options()
                    .write(true)
                    .create_new(true)
                    .open(effect_path)
                    .unwrap();
                effect.write_all(b"42").unwrap();
                effect.sync_all().unwrap();
                Execution::Uncertain(uncertain())
            }
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    let replay = idem
        .execute(scope(), "key", b"args", pending, pending)
        .await
        .unwrap_err();
    assert_eq!(replay.code(), Code::FailedPrecondition);
    drop(idem);

    let restarted = Idempotency::<u32>::open(&journal_path, 16).unwrap();
    let conflict = restarted
        .execute(scope(), "key", b"different", pending, pending)
        .await
        .unwrap_err();
    assert_eq!(conflict.code(), Code::AlreadyExists);
    let result = restarted
        .execute(
            scope(),
            "key",
            b"args",
            move || async move {
                let applied = fs::read_to_string(effect_path)
                    .unwrap()
                    .parse::<u32>()
                    .unwrap();
                Ok(Reconciliation::Completed(Ok(applied)))
            },
            || async { panic!("the durable side effect already exists") },
        )
        .await
        .unwrap();
    assert_eq!(result, 42);
    drop(restarted);

    let restarted = Idempotency::<u32>::open(&journal_path, 16).unwrap();
    assert_eq!(
        restarted
            .execute(scope(), "key", b"args", pending, pending)
            .await
            .unwrap(),
        42
    );
}

#[tokio::test]
async fn replay_requires_confirmed_absence_and_retains_failed_results() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let idem = Idempotency::<u32>::open(&path, 16).unwrap();
    let error = idem
        .execute(scope(), "key", b"args", pending, || {
            ready(Execution::Uncertain(uncertain()))
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    drop(idem);

    let idem = Idempotency::<u32>::open(&path, 16).unwrap();
    let error = idem
        .execute(scope(), "key", b"args", || ready(Err(uncertain())), pending)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    drop(idem);

    let idem = Idempotency::<u32>::open(&path, 16).unwrap();
    let checked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let error = idem
        .execute(
            scope(),
            "key",
            b"args",
            {
                let checked = checked.clone();
                move || async move {
                    checked.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(Reconciliation::NotApplied)
                }
            },
            move || async move {
                assert!(checked.load(std::sync::atomic::Ordering::SeqCst));
                Execution::Completed(Err(Status::with_details(
                    Code::Aborted,
                    "confirmed failure",
                    b"details".as_slice().into(),
                )))
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::Aborted);
    drop(idem);

    let idem = Idempotency::<u32>::open(&path, 16).unwrap();
    let error = idem
        .execute(scope(), "key", b"args", pending, pending)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::Aborted);
    assert_eq!(error.message(), "confirmed failure");
    assert_eq!(error.details(), b"details");
}

#[tokio::test]
async fn key_scope_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let entries = [
        scope(),
        Scope {
            caller: "other".into(),
            ..scope()
        },
        Scope {
            target: "other".into(),
            ..scope()
        },
        Scope {
            method: "other".into(),
            ..scope()
        },
    ];
    let idem = Idempotency::open(&path, 16).unwrap();
    for (value, key_scope) in entries.iter().cloned().enumerate() {
        assert_eq!(
            idem.execute(key_scope, "key", b"args", pending, move || ready(
                Execution::Completed(Ok(value))
            ))
            .await
            .unwrap(),
            value
        );
    }
    drop(idem);
    let idem = Idempotency::<usize>::open(&path, 16).unwrap();
    for (value, key_scope) in entries.into_iter().enumerate() {
        assert_eq!(
            idem.execute(key_scope, "key", b"args", pending, pending)
                .await
                .unwrap(),
            value
        );
    }
}
