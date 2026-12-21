mod tui;

use std::time::Instant;

use clap::{Parser, Subcommand};
use heimianpilu_core::chunk::{chunk_reassemble, chunk_split, ChunkEnvelope};
use heimianpilu_core::group::{group_decrypt, group_encrypt, group_init, group_rotate, GroupFrame, GroupState};
use heimianpilu_core::info_json;
use heimianpilu_core::ratchet::{
    prekey_keygen, ratchet_decrypt, ratchet_encrypt, session_accept, session_init,
    HandshakeMessage, PrekeyPublicBundle, PrekeySecretBundle, RatchetFrame, RatchetState,
};

#[derive(Parser)]
#[command(
    name = "heimianpilu",
    version,
    about = "Black-faced Spoonbill (heimianpilu) — PQ Hybrid Double Ratchet E2E Messaging CLI & TUI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Display library metadata and supported cryptographic primitives
    Info,
    /// Generate a PQ Hybrid (X25519 + ML-KEM-768) prekey bundle pair
    PrekeyGen {
        #[arg(long)]
        peer_id: String,
        #[arg(long, default_value = "pk-v1")]
        kid: String,
    },
    /// Initiate a PQ Hybrid Double Ratchet session against responder's public prekey bundle JSON
    HandshakeInit {
        #[arg(long)]
        initiator_id: String,
        #[arg(long)]
        responder_pk_json: String,
    },
    /// Accept a PQ Hybrid handshake message using responder's secret prekey bundle JSON
    HandshakeAccept {
        #[arg(long)]
        responder_id: String,
        #[arg(long)]
        responder_sk_json: String,
        #[arg(long)]
        handshake_json: String,
    },
    /// Encrypt a message using Double Ratchet state JSON
    RatchetSend {
        #[arg(long)]
        state_json: String,
        #[arg(long)]
        plaintext: String,
        #[arg(long, default_value = "")]
        aad: String,
    },
    /// Decrypt a Double Ratchet frame JSON
    RatchetRecv {
        #[arg(long)]
        state_json: String,
        #[arg(long)]
        frame_json: String,
        #[arg(long, default_value = "")]
        aad: String,
    },
    /// Initialize a Group Sender Keys state
    GroupInit {
        #[arg(long)]
        group_id: String,
        #[arg(long)]
        sender_id: String,
        #[arg(long, default_value_t = 1)]
        epoch: i32,
    },
    /// Encrypt a group message
    GroupSend {
        #[arg(long)]
        state_json: String,
        #[arg(long)]
        plaintext: String,
        #[arg(long, default_value = "")]
        aad: String,
    },
    /// Decrypt a group message
    GroupRecv {
        #[arg(long)]
        state_json: String,
        #[arg(long)]
        frame_json: String,
        #[arg(long, default_value = "")]
        aad: String,
    },
    /// Rotate a group's Sender Key to a new epoch (excluding departed members)
    GroupRotate {
        #[arg(long)]
        state_json: String,
        #[arg(long)]
        new_epoch: i32,
    },
    /// Split a large payload into bounded chunk envelopes
    ChunkSplit {
        #[arg(long)]
        payload: String,
        #[arg(long)]
        msg_id: String,
        #[arg(long, default_value_t = 4000)]
        max_chunk_bytes: usize,
    },
    /// Reassemble chunk envelopes JSON array in any arrival order
    ChunkJoin {
        #[arg(long)]
        chunks_json: String,
    },
    /// Run pure-Rust micro-benchmarks for PQ handshake and Double Ratchet
    Bench {
        #[arg(long, default_value_t = 200)]
        iterations: usize,
    },
    /// Launch interactive 3-pane ratatui TUI monitor
    Tui {
        #[arg(long, default_value_t = true)]
        demo: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Info => {
            println!("{}", serde_json::to_string_pretty(&info_json()).unwrap());
            Ok(())
        }
        Commands::PrekeyGen { peer_id, kid } => prekey_keygen(&peer_id, &kid)
            .map(|v| println!("{}", serde_json::to_string_pretty(&v).unwrap()))
            .map_err(|e| e.to_string()),
        Commands::HandshakeInit {
            initiator_id,
            responder_pk_json,
        } => {
            let pk: PrekeyPublicBundle =
                serde_json::from_str(&responder_pk_json).expect("invalid responder_pk_json");
            session_init(&initiator_id, &pk)
                .map(|v| println!("{}", serde_json::to_string_pretty(&v).unwrap()))
                .map_err(|e| e.to_string())
        }
        Commands::HandshakeAccept {
            responder_id,
            responder_sk_json,
            handshake_json,
        } => {
            let sk: PrekeySecretBundle =
                serde_json::from_str(&responder_sk_json).expect("invalid responder_sk_json");
            let msg: HandshakeMessage =
                serde_json::from_str(&handshake_json).expect("invalid handshake_json");
            session_accept(&responder_id, &sk, &msg)
                .map(|v| println!("{}", serde_json::to_string_pretty(&v).unwrap()))
                .map_err(|e| e.to_string())
        }
        Commands::RatchetSend {
            state_json,
            plaintext,
            aad,
        } => {
            let st: RatchetState = serde_json::from_str(&state_json).expect("invalid state_json");
            ratchet_encrypt(&st, &plaintext, &aad)
                .map(|v| println!("{}", serde_json::to_string_pretty(&v).unwrap()))
                .map_err(|e| e.to_string())
        }
        Commands::RatchetRecv {
            state_json,
            frame_json,
            aad,
        } => {
            let st: RatchetState = serde_json::from_str(&state_json).expect("invalid state_json");
            let fr: RatchetFrame = serde_json::from_str(&frame_json).expect("invalid frame_json");
            ratchet_decrypt(&st, &fr, &aad)
                .map(|v| println!("{}", serde_json::to_string_pretty(&v).unwrap()))
                .map_err(|e| e.to_string())
        }
        Commands::GroupInit {
            group_id,
            sender_id,
            epoch,
        } => group_init(&group_id, &sender_id, epoch)
            .map(|v| println!("{}", serde_json::to_string_pretty(&v).unwrap()))
            .map_err(|e| e.to_string()),
        Commands::GroupSend {
            state_json,
            plaintext,
            aad,
        } => {
            let st: GroupState = serde_json::from_str(&state_json).expect("invalid state_json");
            group_encrypt(&st, &plaintext, &aad)
                .map(|v| println!("{}", serde_json::to_string_pretty(&v).unwrap()))
                .map_err(|e| e.to_string())
        }
        Commands::GroupRecv {
            state_json,
            frame_json,
            aad,
        } => {
            let st: GroupState = serde_json::from_str(&state_json).expect("invalid state_json");
            let fr: GroupFrame = serde_json::from_str(&frame_json).expect("invalid frame_json");
            group_decrypt(&st, &fr, &aad)
                .map(|v| println!("{}", serde_json::to_string_pretty(&v).unwrap()))
                .map_err(|e| e.to_string())
        }
        Commands::GroupRotate {
            state_json,
            new_epoch,
        } => {
            let st: GroupState = serde_json::from_str(&state_json).expect("invalid state_json");
            group_rotate(&st, new_epoch)
                .map(|v| println!("{}", serde_json::to_string_pretty(&v).unwrap()))
                .map_err(|e| e.to_string())
        }
        Commands::ChunkSplit {
            payload,
            msg_id,
            max_chunk_bytes,
        } => chunk_split(&payload, &msg_id, max_chunk_bytes)
            .map(|v| println!("{}", serde_json::to_string_pretty(&v).unwrap()))
            .map_err(|e| e.to_string()),
        Commands::ChunkJoin { chunks_json } => {
            let list: Vec<ChunkEnvelope> =
                serde_json::from_str(&chunks_json).expect("invalid chunks_json");
            chunk_reassemble(&list)
                .map(|v| println!("{}", serde_json::to_string_pretty(&v).unwrap()))
                .map_err(|e| e.to_string())
        }
        Commands::Bench { iterations } => {
            let pk = prekey_keygen("tokyo-sales", "pk-bench").unwrap();
            let t0 = Instant::now();
            let init = session_init("taipei-hq", &pk.pk_bundle).unwrap();
            let acc = session_accept("tokyo-sales", &pk.sk_bundle, &init.handshake_msg).unwrap();
            let hs_us = t0.elapsed().as_micros();

            let mut alice = init.state;
            let mut bob = acc.state;
            let t1 = Instant::now();
            for i in 0..iterations {
                let enc = ratchet_encrypt(&alice, "Cross-border E2E benchmark payload", "bench")
                    .unwrap();
                alice = enc.state;
                let dec = ratchet_decrypt(&bob, &enc.frame, "bench").unwrap();
                bob = dec.state;
                if i % 10 == 9 {
                    let reply = ratchet_encrypt(&bob, "ack", "bench").unwrap();
                    bob = reply.state;
                    let rdec = ratchet_decrypt(&alice, &reply.frame, "bench").unwrap();
                    alice = rdec.state;
                }
            }
            let rt_ms = t1.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "iterations": iterations,
                    "pq_handshake_us": hs_us,
                    "ratchet_roundtrip_total_ms": (rt_ms * 1000.0).round() / 1000.0,
                    "ratchet_per_msg_us": ((rt_ms * 1000.0) / (iterations as f64) * 100.0).round() / 100.0
                }))
                .unwrap()
            );
            Ok(())
        }
        Commands::Tui { demo } => {
            let _ = demo;
            tui::run_tui_demo().map_err(|e| e.to_string())
        }
    };

    if let Err(err) = res {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
