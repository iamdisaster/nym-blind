#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Relays and peers move to the next epoch while a session is open.

use std::sync::Arc;
use std::time::{Duration, Instant};

use core_crypto::{EpochSeed, IdentityKeypair, RelayId};
use mixnet_adapter::{LoopbackMixnet, MixnetBackend};
use rand::rngs::OsRng;
use relay::{BlindRelay, BlindRelayHandle, GraceEpoch, RelayConfig, RelayEpochs};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::{
    BlindEndpoint, BlindStream, EpochTopology, RelayDescriptor, Topologies, TransportConfig,
};

fn short_config() -> TransportConfig {
    let mut cfg = TransportConfig::default();
    cfg.gateway_pool.pool_size = 1;
    cfg.control_retry_interval = Duration::from_millis(80);
    cfg.control_max_attempts = 4;
    cfg.dial_timeout = Duration::from_secs(4);
    cfg.initial_rto = Duration::from_millis(400);
    cfg.min_rto = Duration::from_millis(200);
    cfg.max_rto = Duration::from_secs(2);
    cfg.jitter_floor = Duration::from_millis(20);
    cfg.ack_delay = Duration::from_millis(20);
    cfg.surb_refresh_interval = Duration::from_secs(30);
    cfg.enable_wake_capsule_fallback = false;
    cfg.hop_scotch_interval = Some(Duration::from_millis(700));
    cfg
}

async fn say(from: &mut BlindStream, to: &mut BlindStream, text: &[u8]) {
    from.write_all(text).await.expect("write");
    from.flush().await.expect("flush");
    let mut got = vec![0; text.len()];
    tokio::time::timeout(Duration::from_secs(8), to.read_exact(&mut got))
        .await
        .expect("read in time")
        .expect("read");
    assert_eq!(got, text);
}

async fn meet(from: &BlindEndpoint, to: &BlindEndpoint, at: &mut transport::BlindListener) {
    let (dialed, accepted) = tokio::join!(
        from.dial(to.peer_id()),
        tokio::time::timeout(Duration::from_secs(8), at.accept())
    );
    let mut ours = dialed.expect("dial");
    let mut theirs = accepted.expect("accept in time").expect("accept");
    say(&mut ours, &mut theirs, b"hello").await;
}

/// The next epoch leaves out relay 1 and brings in relay 8. Afterwards nobody accepts the old
/// epoch any more, and the session that began in it still has to get new paths. There are
/// enough relays for both sides to change paths at the same time.
#[tokio::test]
async fn a_session_and_a_listener_survive_the_change_of_epoch() {
    let (old, new) = (
        EpochSeed::from_bytes([0x22; 32]),
        EpochSeed::from_bytes([0x33; 32]),
    );
    let mixnet = LoopbackMixnet::new();
    let backend: Arc<dyn MixnetBackend> = Arc::new(mixnet.clone());
    let mut relays: Vec<BlindRelayHandle> = Vec::new();
    for i in 1..=8u8 {
        let relay_id = RelayId::from_bytes([i; 32]);
        let endpoint = mixnet.spawn_relay_endpoint(relay_id).await.expect("relay");
        relays.push(BlindRelay::spawn(
            RelayConfig::new(relay_id, 2, old),
            endpoint,
        ));
    }
    let list = |epoch_id, seed, relays: &[BlindRelayHandle]| {
        let relays = relays
            .iter()
            .map(|r| RelayDescriptor {
                relay_id: r.relay_id(),
                address: r.relay_address(),
            })
            .collect();
        EpochTopology::from_unsigned(epoch_id, seed, relays, 60, 0, 8).expect("topology")
    };
    let (first, second) = (list(2, old, &relays[..7]), list(3, new, &relays[1..]));

    let peer = |topology: &EpochTopology| {
        BlindEndpoint::new(
            IdentityKeypair::generate(&mut OsRng),
            topology.clone(),
            Arc::clone(&backend),
            short_config(),
        )
    };
    let anna = peer(&first).await.expect("anna");
    let john = peer(&first).await.expect("john");
    let mut listener = anna.listen().await.expect("listen");
    let (dialed, accepted) = tokio::join!(john.dial(anna.peer_id()), listener.accept());
    let (mut johns, mut annas) = (dialed.expect("dial"), accepted.expect("accept"));
    say(&mut johns, &mut annas, b"in the old epoch").await;

    for relay in &relays {
        relay.set_epochs(RelayEpochs {
            epoch_id: 3,
            epoch_seed: new,
            grace: Some(GraceEpoch {
                epoch_id: 2,
                epoch_seed: old,
                expires_at_unix_secs: None,
            }),
        });
    }
    // Anna is first, so for a while the two have different lists.
    let both = || Topologies::new(second.clone(), Some(first.clone()), None).expect("topologies");
    anna.set_topologies(both());
    assert_eq!(anna.topology().epoch_id(), 3);
    say(&mut johns, &mut annas, b"only anna has moved").await;
    meet(&john, &anna, &mut listener).await;
    john.set_topologies(both());
    say(&mut annas, &mut johns, b"both have moved").await;

    // The old epoch is over for everybody.
    for relay in &relays {
        relay.set_epochs(RelayEpochs {
            epoch_id: 3,
            epoch_seed: new,
            grace: None,
        });
    }
    for peer in [&anna, &john] {
        peer.set_topologies(Topologies::new(second.clone(), None, None).expect("topologies"));
    }

    let gone = relays[0].relay_id();
    let before = (
        johns.stats().hop_scotch_rotations_completed,
        annas.stats().hop_scotch_rotations_completed,
    );
    let begun = Instant::now();
    loop {
        say(&mut johns, &mut annas, b"still here").await;
        say(&mut annas, &mut johns, b"me too").await;
        let moved = johns.stats().hop_scotch_rotations_completed >= before.0 + 2
            && annas.stats().hop_scotch_rotations_completed >= before.1 + 2;
        let left = [&johns, &annas].iter().all(|s| {
            let now = s.active_relay_snapshot();
            !now.rx_active.contains(&gone) && !now.tx_active.contains(&gone)
        });
        if moved && left {
            break;
        }
        assert!(
            begun.elapsed() < Duration::from_secs(60),
            "no new paths in the new epoch: {:?} {:?}",
            johns.stats(),
            annas.stats()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Somebody who only knows the new epoch finds the listener that started in the old one.
    let maria = peer(&second).await.expect("maria");
    meet(&maria, &anna, &mut listener).await;
}
