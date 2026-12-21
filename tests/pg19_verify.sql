-- heimianpilu v0.1.0 live PostgreSQL 19.0 verification & parallel benchmark
\set ON_ERROR_STOP on
\timing on

DROP EXTENSION IF EXISTS heimianpilu CASCADE;
CREATE EXTENSION heimianpilu;
CREATE EXTENSION IF NOT EXISTS daguanjiu;
CREATE EXTENSION IF NOT EXISTS hufu;

SELECT hmp_version() AS version, hmp_info() AS info;

-- 1. pg_proc audit: 16/16 PARALLEL SAFE, 10 IMMUTABLE + 6 VOLATILE
SELECT
    count(*) AS total_funcs,
    count(*) FILTER (WHERE proparallel = 's') AS parallel_safe,
    count(*) FILTER (WHERE provolatile = 'i') AS immutable_cnt,
    count(*) FILTER (WHERE provolatile = 'v') AS volatile_cnt
FROM pg_proc
WHERE proname LIKE 'hmp_%';

SELECT proname, provolatile, proparallel
FROM pg_proc
WHERE proname LIKE 'hmp_%'
ORDER BY proname;

-- 2. Full Functional Verification + 3-Extension Live SQL Pipeline (daguanjiu x heimianpilu x hufu)
DO $$
DECLARE
    -- daguanjiu identity
    v_now        bigint := 1798000000;
    v_ca         jsonb;
    v_tpe_mem    jsonb;
    v_tpe_cert   jsonb;
    v_cert_check jsonb;

    -- heimianpilu PQ Hybrid Double Ratchet
    v_tyo_pk     jsonb;
    v_init       jsonb;
    v_acc        jsonb;
    v_tpe_st     jsonb;
    v_tyo_st     jsonb;
    v_m0         jsonb;
    v_m1         jsonb;
    v_m2         jsonb;
    v_d2         jsonb;
    v_d0         jsonb;
    v_d1         jsonb;
    v_reply      jsonb;
    v_dreply     jsonb;
    v_replay_blocked boolean := false;
    v_aad_blocked    boolean := false;

    -- heimianpilu Group Sender Keys & Epoch Rotation
    v_grp1       jsonb;
    v_ex_grp1    jsonb;
    v_ge1        jsonb;
    v_gd1        jsonb;
    v_grp2       jsonb;
    v_ge2        jsonb;
    v_gd2        jsonb;
    v_ex_blocked boolean := false;

    -- heimianpilu Sliding Replay Window
    v_rw0        jsonb;
    v_rw3        jsonb;
    v_rw3_dup    jsonb;
    v_rw1        jsonb;

    -- heimianpilu Chunking & Reassembly
    v_big        text;
    v_chunks     jsonb;
    v_rev_chunks jsonb;
    v_reasm      jsonb;

    -- heimianpilu Transcript Hash Chain
    v_g0         text := repeat('0', 64);
    v_h1         text;
    v_h2         text;
    v_h3         text;
    v_tx_ok      jsonb;
    v_tx_bad     jsonb;

    -- hufu PQ Hybrid Archive Seal
    v_archive_kp jsonb;
    v_sealed     text;
    v_opened     text;
BEGIN
    -- Step A (daguanjiu): Verify Taipei HQ sender certificate before trusting session
    v_ca       := dgj_ca_keygen('Seabreeze Holdings', 'root-2026');
    v_tpe_mem  := dgj_member_keygen('taipei-hq', 'Shufen', 'CFO', 'Finance', 'cfo-tpe');
    v_tpe_cert := dgj_issue_cert(v_ca->>'sk', 'Seabreeze Holdings', 'taipei-hq', 'Shufen', 'CFO', 'Finance', v_tpe_mem->>'pk', 50000000, v_now - 86400, v_now + 86400*180, 'ser-tpe-001');
    v_cert_check := dgj_verify_cert(v_tpe_cert, v_ca->>'pk', v_now);
    IF NOT (v_cert_check->>'valid')::boolean THEN
        RAISE EXCEPTION 'daguanjiu cert verification failed';
    END IF;

    -- Step B (heimianpilu): PQ Hybrid Handshake (X25519 + ML-KEM-768)
    v_tyo_pk := hmp_prekey_keygen('tokyo-sales', 'pk-jp-2026');
    v_init   := hmp_session_init('taipei-hq', v_tyo_pk->'pk_bundle');
    v_acc    := hmp_session_accept('tokyo-sales', v_tyo_pk->'sk_bundle', v_init->'handshake_msg');

    IF (v_init->>'session_id') <> (v_acc->>'session_id') THEN
        RAISE EXCEPTION 'session_id mismatch';
    END IF;

    v_tpe_st := v_init->'state';
    v_tyo_st := v_acc->'state';

    -- Step C: Alice sends 3 frames; Bob receives out-of-order: 2, 0, 1
    v_m0 := hmp_ratchet_encrypt(v_tpe_st, 'Frame 0: Q4 wire mandate verified by daguanjiu', 'room:tpe-tyo');
    v_tpe_st := v_m0->'state';
    v_m1 := hmp_ratchet_encrypt(v_tpe_st, 'Frame 1: JPY/TWD CTA rate 0.2145', 'room:tpe-tyo');
    v_tpe_st := v_m1->'state';
    v_m2 := hmp_ratchet_encrypt(v_tpe_st, 'Frame 2: Release shipment #904', 'room:tpe-tyo');
    v_tpe_st := v_m2->'state';

    v_d2 := hmp_ratchet_decrypt(v_tyo_st, v_m2->'frame', 'room:tpe-tyo');
    v_tyo_st := v_d2->'state';
    IF (v_d2->>'plaintext') <> 'Frame 2: Release shipment #904' OR NOT (v_d2->>'was_out_of_order')::boolean THEN
        RAISE EXCEPTION 'out-of-order frame 2 failed';
    END IF;

    v_d0 := hmp_ratchet_decrypt(v_tyo_st, v_m0->'frame', 'room:tpe-tyo');
    v_tyo_st := v_d0->'state';
    v_d1 := hmp_ratchet_decrypt(v_tyo_st, v_m1->'frame', 'room:tpe-tyo');
    v_tyo_st := v_d1->'state';
    IF (v_d1->>'plaintext') <> 'Frame 1: JPY/TWD CTA rate 0.2145' THEN
        RAISE EXCEPTION 'skipped key frame 1 failed';
    END IF;

    -- Replay of frame 1 MUST FAIL
    BEGIN
        PERFORM hmp_ratchet_decrypt(v_tyo_st, v_m1->'frame', 'room:tpe-tyo');
    EXCEPTION WHEN OTHERS THEN
        v_replay_blocked := true;
    END;
    IF NOT v_replay_blocked THEN
        RAISE EXCEPTION 'replayed frame 1 was NOT blocked';
    END IF;

    -- Bob replies -> DH ratchet step increments to 2 (Post-Compromise Security)
    v_reply := hmp_ratchet_encrypt(v_tyo_st, 'Tokyo ACK: DH ratchet rotated', 'room:tpe-tyo');
    v_tyo_st := v_reply->'state';
    IF ((v_reply->'frame'->>'dh_step')::int) <> 2 THEN
        RAISE EXCEPTION 'expected dh_step=2 on reply';
    END IF;

    -- Tampered AAD MUST FAIL
    BEGIN
        PERFORM hmp_ratchet_decrypt(v_tpe_st, v_reply->'frame', 'room:wrong');
    EXCEPTION WHEN OTHERS THEN
        v_aad_blocked := true;
    END;
    IF NOT v_aad_blocked THEN
        RAISE EXCEPTION 'tampered AAD was NOT blocked';
    END IF;

    v_dreply := hmp_ratchet_decrypt(v_tpe_st, v_reply->'frame', 'room:tpe-tyo');
    v_tpe_st := v_dreply->'state';
    IF (v_dreply->>'plaintext') <> 'Tokyo ACK: DH ratchet rotated' THEN
        RAISE EXCEPTION 'reply decrypt mismatch';
    END IF;

    -- Step D: Group Sender Keys + Ex-Employee Epoch Rotation
    v_grp1    := hmp_group_init('grp-treasury', 'taipei-hq', 1);
    v_ex_grp1 := v_grp1;
    v_ge1     := hmp_group_encrypt(v_grp1, 'Epoch 1 treasury update', 'grp');
    v_gd1     := hmp_group_decrypt(v_ex_grp1, v_ge1->'frame', 'grp');
    v_ex_grp1 := v_gd1->'state';

    v_grp2 := hmp_group_rotate(v_ge1->'state', 2);
    v_ge2  := hmp_group_encrypt(v_grp2, 'Epoch 2 post-revocation mandate', 'grp');
    v_gd2  := hmp_group_decrypt(v_grp2, v_ge2->'frame', 'grp');
    IF (v_gd2->>'plaintext') <> 'Epoch 2 post-revocation mandate' THEN
        RAISE EXCEPTION 'group epoch 2 decrypt failed';
    END IF;

    BEGIN
        PERFORM hmp_group_decrypt(v_ex_grp1, v_ge2->'frame', 'grp');
    EXCEPTION WHEN OTHERS THEN
        v_ex_blocked := true;
    END;
    IF NOT v_ex_blocked THEN
        RAISE EXCEPTION 'ex-member epoch 1 was NOT blocked from epoch 2';
    END IF;

    -- Step E: Sliding Replay Window
    v_rw0     := hmp_replay_check('{}'::jsonb, 0, 64);
    v_rw3     := hmp_replay_check(v_rw0->'state', 3, 64);
    v_rw3_dup := hmp_replay_check(v_rw3->'state', 3, 64);
    v_rw1     := hmp_replay_check(v_rw3->'state', 1, 64);
    IF (v_rw3_dup->>'accepted')::boolean OR NOT (v_rw1->>'accepted')::boolean THEN
        RAISE EXCEPTION 'sliding replay window check failed';
    END IF;

    -- Step F: Chunking & Out-of-order Reassembly of encrypted frame payload
    v_big    := repeat((v_reply->'frame')::text, 10);
    v_chunks := hmp_chunk_split(v_big, 'msg-notify-01', 1024);
    SELECT jsonb_agg(elem ORDER BY ord DESC) INTO v_rev_chunks
    FROM jsonb_array_elements(v_chunks) WITH ORDINALITY AS t(elem, ord);
    v_reasm := hmp_chunk_reassemble(v_rev_chunks);
    IF NOT (v_reasm->>'complete')::boolean OR (v_reasm->>'payload') <> v_big THEN
        RAISE EXCEPTION 'chunk reassembly failed';
    END IF;

    -- Step G: BLAKE3 Transcript Hash Chain
    v_h1 := hmp_transcript_link(v_g0, v_m0->'frame'->>'frame_digest');
    v_h2 := hmp_transcript_link(v_h1, v_m1->'frame'->>'frame_digest');
    v_h3 := hmp_transcript_link(v_h2, v_reply->'frame'->>'frame_digest');
    v_tx_ok := hmp_transcript_verify(jsonb_build_array(
        jsonb_build_object('prev_hash', v_g0, 'frame_digest', v_m0->'frame'->>'frame_digest', 'expected_hash', v_h1),
        jsonb_build_object('prev_hash', v_h1, 'frame_digest', v_m1->'frame'->>'frame_digest', 'expected_hash', v_h2),
        jsonb_build_object('prev_hash', v_h2, 'frame_digest', v_reply->'frame'->>'frame_digest', 'expected_hash', v_h3)
    ));
    v_tx_bad := hmp_transcript_verify(jsonb_build_array(
        jsonb_build_object('prev_hash', v_g0, 'frame_digest', v_m0->'frame'->>'frame_digest', 'expected_hash', v_h1),
        jsonb_build_object('prev_hash', v_h1, 'frame_digest', 'tampered', 'expected_hash', v_h2)
    ));
    IF NOT (v_tx_ok->>'valid')::boolean OR (v_tx_bad->>'valid')::boolean THEN
        RAISE EXCEPTION 'transcript chain verification failed';
    END IF;

    -- Step H (hufu): Archive sealed audit bundle via PQ Hybrid X25519 + ML-KEM-768
    v_archive_kp := hfu_kem_keygen('audit-vault-2026');
    v_sealed := hfu_seal(
        jsonb_build_object(
            'cert_serial', v_tpe_cert->>'serial',
            'session_id', v_init->>'session_id',
            'transcript_head', v_h3,
            'chunks_blake3', v_reasm->>'blake3_hex'
        )::text,
        v_archive_kp->>'pk',
        'archive:seabreeze-e2e'
    );
    v_opened := hfu_open(v_sealed, v_archive_kp->>'sk', 'archive:seabreeze-e2e');
    IF (v_opened::jsonb->>'transcript_head') <> v_h3 THEN
        RAISE EXCEPTION 'hufu archive seal roundtrip failed';
    END IF;

    RAISE NOTICE 'ALL 3-EXTENSION PIPELINE CHECKS PASSED (daguanjiu x heimianpilu x hufu) | session=% | chunks=% | transcript_checked=%',
        v_init->>'session_id', jsonb_array_length(v_chunks), v_tx_ok->>'checked';
END $$;

-- 3. Live PG 19.0 10,000-row Parallel Benchmark (4 workers vs 0 workers)
DROP TABLE IF EXISTS _hmp_bench;
CREATE TABLE _hmp_bench AS
SELECT
    g AS id,
    hmp_chunk_split(repeat('Seabreeze-E2E-Frame-Payload-' || g::text || '-', 40), 'm-' || g::text, 512) AS chunks
FROM generate_series(1, 10000) AS g;
ANALYZE _hmp_bench;

-- Serial (0 parallel workers)
SET max_parallel_workers_per_gather = 0;
EXPLAIN (ANALYZE, TIMING OFF, SUMMARY ON)
SELECT count(*) FILTER (WHERE (hmp_chunk_reassemble(chunks)->>'complete')::boolean)
FROM _hmp_bench;

-- Parallel (4 workers)
SET max_parallel_workers_per_gather = 4;
SET parallel_setup_cost = 0;
SET parallel_tuple_cost = 0;
SET min_parallel_table_scan_size = 0;
EXPLAIN (ANALYZE, TIMING OFF, SUMMARY ON)
SELECT count(*) FILTER (WHERE (hmp_chunk_reassemble(chunks)->>'complete')::boolean)
FROM _hmp_bench;

DROP TABLE _hmp_bench;
