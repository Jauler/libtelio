//! Finds out whether the connection to the server still works, by asking it.
//!
//! TCP keepalives can't do that well on devices that sleep, because the timers of the kernel
//! stand still while they are suspended.

use super::proto::{Error, FrameType};
use std::time::Duration;
use telio_utils::{telio_log_debug, telio_log_info, Instant};
use tokio::{
    sync::{mpsc, watch},
    time::{sleep, timeout},
};

/// How long the server has to send anything after a ping. Only time awake counts, or an answer
/// that arrived while the device was suspended would come too late.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);

/// How soon after a suspend it's noticed that something is due
const CHECK_PERIOD: Duration = Duration::from_secs(5);

/// Frames for the server itself, and not for other peers
pub type OwnFrame = (FrameType, Vec<u8>);

/// Pings the server whenever it was silent for `interval`, suspended or not. Any frame counts as
/// an answer. Ends with an error when there is none.
///
/// There is also a ping at the start, which tells the server that we know pings, so that it can
/// expect answers to its own.
pub async fn watch_server(
    interval: Duration,
    mut last_received: watch::Receiver<Instant>,
    frames: mpsc::Sender<OwnFrame>,
) -> Error {
    let ping = || {
        // It's only full when nothing can be written, and then there won't be an answer
        let _ = frames.try_send((FrameType::Ping, vec![0; 8]));
    };
    ping();
    loop {
        let silent = last_received.borrow_and_update().elapsed();
        if silent < interval {
            sleep((interval - silent).min(CHECK_PERIOD)).await;
            continue;
        }
        telio_log_debug!("Pinging DERP server, silent for {:?}", silent);
        ping();
        match timeout(ANSWER_TIMEOUT, last_received.changed()).await {
            Ok(Ok(())) => {}
            // The reader has ended, and tells why itself
            Ok(Err(_)) => std::future::pending().await,
            Err(elapsed) => {
                telio_log_info!("DERP server didn't answer a ping");
                return elapsed.into();
            }
        }
    }
}

/// Like `tokio::time::sleep`, but time during which the device was suspended counts as well
pub async fn suspend_aware_sleep(duration: Duration) {
    let start = Instant::now();
    while let Some(left) = duration.checked_sub(start.elapsed()) {
        if left.is_zero() {
            break;
        }
        sleep(left.min(CHECK_PERIOD)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTERVAL: Duration = Duration::from_secs(125);

    struct Connection {
        received: watch::Sender<Instant>,
        written: mpsc::Receiver<OwnFrame>,
        watching: tokio::task::JoinHandle<Error>,
    }

    fn connection() -> Connection {
        let (received, last_received) = watch::channel(Instant::now());
        let (frames, written) = mpsc::channel(1);
        let watching = tokio::spawn(watch_server(INTERVAL, last_received, frames));
        Connection {
            received,
            written,
            watching,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_a_silent_server_is_pinged_and_given_up() {
        let mut c = connection();
        let start = Instant::now();
        for expected in [0, 125] {
            assert_eq!(c.written.recv().await.unwrap().0, FrameType::Ping);
            assert_eq!(start.elapsed().as_secs(), expected);
        }
        assert!(matches!(
            c.watching.await.unwrap(),
            Error::ConnectionTimeoutError(_)
        ));
        assert_eq!(start.elapsed().as_secs(), 140);
    }

    #[tokio::test(start_paused = true)]
    async fn test_anything_received_is_an_answer() {
        let mut c = connection();
        c.written.recv().await.unwrap();
        for _ in 0..5 {
            let start = Instant::now();
            c.written.recv().await.unwrap();
            assert_eq!(start.elapsed().as_secs(), 125);
            sleep(Duration::from_secs(14)).await;
            c.received.send_replace(Instant::now());
        }
        // No pings while others send something
        for _ in 0..20 {
            sleep(Duration::from_secs(100)).await;
            c.received.send_replace(Instant::now());
        }
        assert!(c.written.try_recv().is_err());
        assert!(!c.watching.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn test_a_writer_that_is_stuck_does_not_hide_a_dead_connection() {
        let (_received, last_received) = watch::channel(Instant::now());
        let (frames, _written) = mpsc::channel(1);
        frames.try_send((FrameType::Pong, vec![])).unwrap();
        let start = Instant::now();
        watch_server(INTERVAL, last_received, frames).await;
        assert_eq!(start.elapsed().as_secs(), 140);
    }

    #[tokio::test(start_paused = true)]
    async fn test_suspend_aware_sleep_takes_as_long_as_asked() {
        let start = Instant::now();
        suspend_aware_sleep(Duration::from_millis(12_500)).await;
        assert_eq!(start.elapsed().as_millis(), 12_500);
        suspend_aware_sleep(Duration::ZERO).await;
        assert_eq!(start.elapsed().as_millis(), 12_500);
    }
}
