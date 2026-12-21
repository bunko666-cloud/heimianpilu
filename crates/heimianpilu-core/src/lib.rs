pub mod chunk;
pub mod error;
pub mod group;
pub mod ratchet;
pub mod replay;
pub mod transcript;
pub mod wire;

pub use wire::{info_json, FORMAT_VERSION, VERSION};

#[cfg(test)]
mod tests {
    use crate::chunk::{chunk_reassemble, chunk_split};
    use crate::group::{
        group_decrypt, group_encrypt, group_init, group_open_distribution, group_rotate,
        group_seal_distribution,
    };
    use crate::ratchet::{prekey_keygen, ratchet_decrypt, ratchet_encrypt, session_accept, session_init};
    use crate::replay::replay_check;
    use crate::transcript::{transcript_link, transcript_verify, TranscriptEntry};

    #[test]
    fn test_pq_hybrid_handshake_and_bidirectional_double_ratchet() {
        let bob_prekey = prekey_keygen("tokyo-sales", "pk-jp-2026").unwrap();
        let init_out = session_init("taipei-hq", &bob_prekey.pk_bundle).unwrap();
        let accept_out =
            session_accept("tokyo-sales", &bob_prekey.sk_bundle, &init_out.handshake_msg).unwrap();
        assert_eq!(init_out.session_id, accept_out.session_id);

        let mut alice = init_out.state;
        let mut bob = accept_out.state;

        // Turn 1: Alice -> Bob
        let e1 = ratchet_encrypt(&alice, "Q4 consolidation wire confirmed", "ch:taipei-tokyo").unwrap();
        alice = e1.state;
        assert_eq!(e1.frame.dh_step, 1);

        let d1 = ratchet_decrypt(&bob, &e1.frame, "ch:taipei-tokyo").unwrap();
        bob = d1.state;
        assert_eq!(d1.plaintext, "Q4 consolidation wire confirmed");
        assert_eq!(d1.dh_step, 1);
        assert!(!d1.was_out_of_order);

        // Turn 2: Bob -> Alice (triggers Bob's DH ratchet step -> dh_step = 2)
        let e2 = ratchet_encrypt(&bob, "Tokyo branch verified invoice #8821", "ch:taipei-tokyo").unwrap();
        bob = e2.state;
        assert_eq!(e2.frame.dh_step, 2);

        let d2 = ratchet_decrypt(&alice, &e2.frame, "ch:taipei-tokyo").unwrap();
        alice = d2.state;
        assert_eq!(d2.plaintext, "Tokyo branch verified invoice #8821");
        assert_eq!(d2.dh_step, 2);

        // Turn 3: Alice -> Bob (triggers Alice's DH ratchet step -> dh_step = 3, PCS)
        let e3 = ratchet_encrypt(&alice, "Post-compromise recovery verified", "ch:taipei-tokyo").unwrap();
        alice = e3.state;
        assert_eq!(e3.frame.dh_step, 3);

        // Tampered AAD must fail
        assert!(ratchet_decrypt(&bob, &e3.frame, "ch:wrong-room").is_err());

        let d3 = ratchet_decrypt(&bob, &e3.frame, "ch:taipei-tokyo").unwrap();
        bob = d3.state;
        assert_eq!(d3.plaintext, "Post-compromise recovery verified");
        assert_eq!(d3.dh_step, 3);

        // Turn 4: Bob -> Alice (dh_step = 4)
        let e4 = ratchet_encrypt(&bob, "Acknowledged from Tokyo", "ch:taipei-tokyo").unwrap();
        assert_eq!(e4.frame.dh_step, 4);
        let d4 = ratchet_decrypt(&alice, &e4.frame, "ch:taipei-tokyo").unwrap();
        assert_eq!(d4.plaintext, "Acknowledged from Tokyo");
        assert_eq!(d4.dh_step, 4);
    }

    #[test]
    fn test_double_ratchet_out_of_order_and_replay_rejection() {
        let bob_prekey = prekey_keygen("sg-hub", "pk-sg-1").unwrap();
        let init_out = session_init("taipei-hq", &bob_prekey.pk_bundle).unwrap();
        let accept_out =
            session_accept("sg-hub", &bob_prekey.sk_bundle, &init_out.handshake_msg).unwrap();

        let mut alice = init_out.state;
        let mut bob = accept_out.state;

        let m0 = ratchet_encrypt(&alice, "msg-0-first", "aad").unwrap();
        alice = m0.state;
        let m1 = ratchet_encrypt(&alice, "msg-1-second", "aad").unwrap();
        alice = m1.state;
        let m2 = ratchet_encrypt(&alice, "msg-2-third", "aad").unwrap();

        // Bob receives msg 2 first, then msg 0, then msg 1
        let r2 = ratchet_decrypt(&bob, &m2.frame, "aad").unwrap();
        bob = r2.state;
        assert_eq!(r2.plaintext, "msg-2-third");
        assert!(r2.was_out_of_order);
        assert_eq!(bob.skipped_keys.len(), 2);

        let r0 = ratchet_decrypt(&bob, &m0.frame, "aad").unwrap();
        bob = r0.state;
        assert_eq!(r0.plaintext, "msg-0-first");
        assert!(r0.was_out_of_order);
        assert_eq!(bob.skipped_keys.len(), 1);

        let r1 = ratchet_decrypt(&bob, &m1.frame, "aad").unwrap();
        bob = r1.state;
        assert_eq!(r1.plaintext, "msg-1-second");
        assert!(r1.was_out_of_order);
        assert_eq!(bob.skipped_keys.len(), 0);

        // Replaying msg 1 a second time MUST FAIL
        let replay_err = ratchet_decrypt(&bob, &m1.frame, "aad");
        assert!(replay_err.is_err());
    }

    #[test]
    fn test_group_sender_keys_and_ex_employee_epoch_rotation() {
        let active_pk = prekey_keygen("cfo-shufen", "pk-cfo").unwrap();
        let mut sender_ep1 = group_init("grp-treasury", "ceo-qiwen", 1).unwrap();

        // Seal epoch 1 key to active member & ex-member copy
        let dist1 = group_seal_distribution(&sender_ep1, &active_pk.pk_bundle).unwrap();
        let active_ep1 = group_open_distribution(&active_pk.sk_bundle, &dist1).unwrap();
        let ex_member_ep1 = sender_ep1.clone();

        let g1 = group_encrypt(&sender_ep1, "Epoch 1: Q4 budget draft", "treasury").unwrap();
        sender_ep1 = g1.state;

        let dec_active = group_decrypt(&active_ep1, &g1.frame, "treasury").unwrap();
        assert_eq!(dec_active.plaintext, "Epoch 1: Q4 budget draft");

        let dec_ex = group_decrypt(&ex_member_ep1, &g1.frame, "treasury").unwrap();
        assert_eq!(dec_ex.plaintext, "Epoch 1: Q4 budget draft");

        // Employee departs -> rotate to epoch 2 (distribute ONLY to active member)
        let sender_ep2 = group_rotate(&sender_ep1, 2).unwrap();
        let dist2 = group_seal_distribution(&sender_ep2, &active_pk.pk_bundle).unwrap();
        let active_ep2 = group_open_distribution(&active_pk.sk_bundle, &dist2).unwrap();

        let g2 = group_encrypt(&sender_ep2, "Epoch 2: New wire mandate", "treasury").unwrap();
        let dec_active2 = group_decrypt(&active_ep2, &g2.frame, "treasury").unwrap();
        assert_eq!(dec_active2.plaintext, "Epoch 2: New wire mandate");
        assert_eq!(dec_active2.epoch, 2);

        // Ex-member holding epoch 1 key CANNOT decrypt epoch 2 frame
        let ex_fail = group_decrypt(&dec_ex.state, &g2.frame, "treasury");
        assert!(ex_fail.is_err());
    }

    #[test]
    fn test_sliding_replay_window_and_gap_detection() {
        let r0 = replay_check(None, 0, 64).unwrap();
        assert!(r0.accepted);
        assert!(r0.missing_seqs.is_empty());

        // Jump to seq 3 -> missing [1, 2]
        let r3 = replay_check(Some(&r0.state), 3, 64).unwrap();
        assert!(r3.accepted);
        assert_eq!(r3.missing_seqs, vec![1, 2]);

        // Duplicate seq 3 -> rejected
        let r3_dup = replay_check(Some(&r3.state), 3, 64).unwrap();
        assert!(!r3_dup.accepted);
        assert_eq!(r3_dup.reason, "replay_duplicate");

        // Out-of-order seq 1 arrives -> accepted, only [2] still missing
        let r1 = replay_check(Some(&r3.state), 1, 64).unwrap();
        assert!(r1.accepted);
        assert_eq!(r1.reason, "ok_out_of_order");
        assert_eq!(r1.missing_seqs, vec![2]);

        // Duplicate seq 1 -> rejected
        let r1_dup = replay_check(Some(&r1.state), 1, 64).unwrap();
        assert!(!r1_dup.accepted);
        assert_eq!(r1_dup.reason, "replay_duplicate");

        // Jump far ahead -> seq 0 becomes stale
        let r100 = replay_check(Some(&r1.state), 100, 64).unwrap();
        assert!(r100.accepted);
        let r0_stale = replay_check(Some(&r100.state), 0, 64).unwrap();
        assert!(!r0_stale.accepted);
        assert_eq!(r0_stale.reason, "stale_outside_window");
    }

    #[test]
    fn test_chunk_split_shuffled_reassembly_and_tamper_rejection() {
        let big = "Seabreeze-Holdings-Consolidated-Ledger-Row-".repeat(300);
        let chunks = chunk_split(&big, "msg-big-01", 2048).unwrap();
        assert!(chunks.len() > 3);

        // Partial chunks report missing_indices
        let partial = chunk_reassemble(&chunks[1..]).unwrap();
        assert!(!partial.complete);
        assert_eq!(partial.missing_indices, vec![0]);

        // Shuffled reverse order reassembles cleanly
        let mut shuffled = chunks.clone();
        shuffled.reverse();
        let reassembled = chunk_reassemble(&shuffled).unwrap();
        assert!(reassembled.complete);
        assert_eq!(reassembled.payload.as_deref(), Some(big.as_str()));

        // Tampered chunk fails integrity check
        let mut tampered = chunks;
        tampered[1].payload_b64 = crate::wire::encode_b64url(b"corrupted-chunk-bytes");
        assert!(chunk_reassemble(&tampered).is_err());
    }

    #[test]
    fn test_transcript_hash_chain() {
        let h0 = "0".repeat(64);
        let h1 = transcript_link(&h0, "digest-frame-1", "hmp-tx-v1");
        let h2 = transcript_link(&h1, "digest-frame-2", "hmp-tx-v1");
        let h3 = transcript_link(&h2, "digest-frame-3", "hmp-tx-v1");

        let entries = vec![
            TranscriptEntry { prev_hash: h0.clone(), frame_digest: "digest-frame-1".into(), expected_hash: h1.clone() },
            TranscriptEntry { prev_hash: h1.clone(), frame_digest: "digest-frame-2".into(), expected_hash: h2.clone() },
            TranscriptEntry { prev_hash: h2.clone(), frame_digest: "digest-frame-3".into(), expected_hash: h3.clone() },
        ];
        let ok = transcript_verify(&entries, "hmp-tx-v1");
        assert!(ok.valid);
        assert_eq!(ok.checked, 3);

        let mut broken = entries;
        broken[1].frame_digest = "tampered-digest".into();
        let bad = transcript_verify(&broken, "hmp-tx-v1");
        assert!(!bad.valid);
        assert_eq!(bad.broken_at, Some(1));
    }
}
