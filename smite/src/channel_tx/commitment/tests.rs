//! BOLT 3 commitment transaction tests.

mod harness;

use std::str::FromStr;

use super::*;
use harness::run_commitment_vectors;

/// The opener's secret key used by `sample_chan_config` and signing tests.
const OPENER_PRIVKEY: &str = "30ff4956bbdd3222d44cc5e8a1261dab1e07957bdac5ae88fe3261ef321f3749";
/// The acceptor's secret key used by `sample_chan_config` and signing tests.
const ACCEPTOR_PRIVKEY: &str = "1552dfba4f6cf29a62a0af13c8d6981d36d0ef8d61ba10fb0fe90da7634d7e13";

fn pubkey(hex_str: &str) -> PublicKey {
    PublicKey::from_str(hex_str).expect("valid pubkey")
}

fn privkey(hex_str: &str) -> SecretKey {
    SecretKey::from_str(hex_str).expect("valid secret key")
}

#[test]
fn obscuring_factor() {
    let opener_payment_basepoint =
        pubkey("034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa");
    let acceptor_payment_basepoint =
        pubkey("032c0b7cf95324a07d05398b240174dc0c2be444d96b159aa6c7f7b1e668680991");
    let factor = compute_obscuring_factor(&opener_payment_basepoint, &acceptor_payment_basepoint);
    assert_eq!(factor, 0x2bb0_3852_1914);
}

// BOLT 3 Appendix C: Commitment and HTLC Transaction Test Vectors
//    https://github.com/lightning/bolts/blob/master/03-transactions.md#appendix-c-commitment-and-htlc-transaction-test-vectors
#[test]
fn bolt3_appendix_c_legacy_vectors() {
    run_commitment_vectors(include_str!("test_vectors/bolt3_appendix_c_legacy.json"));
}

// BOLT 3 Appendix F: Commitment and HTLC Transaction Test Vectors (anchors)
//    https://github.com/lightning/bolts/blob/master/03-transactions.md#appendix-f-commitment-and-htlc-transaction-test-vectors-anchors
#[test]
fn bolt3_appendix_f_anchor_vectors() {
    run_commitment_vectors(include_str!("test_vectors/bolt3_appendix_f_anchor.json"));
}

// Vectors not from BOLT 3, covering edge cases the appendices do not.
#[test]
fn custom_legacy_vectors() {
    run_commitment_vectors(include_str!("test_vectors/custom_legacy.json"));
}

// Vectors not from BOLT 3, covering edge cases the appendices do not.
#[test]
fn custom_anchor_vectors() {
    run_commitment_vectors(include_str!("test_vectors/custom_anchor.json"));
}

// BOLT 3 Appendix E: Key Derivation Test Vectors
//    https://github.com/lightning/bolts/blob/master/03-transactions.md#appendix-e-key-derivation-test-vectors

#[test]
fn derive_pubkey_from_basepoint() {
    let basepoint = pubkey("036d6caac248af96f6afa7f904f550253a0f3ef3f5aa2fe6838a95b216691468e2");
    let per_commitment_point =
        pubkey("025f7117a78150fe2ef97db7cfc83bd57b2e2c0d0dd25eaf467a4a1c2a45ce1486");
    let localpubkey = derive_pubkey(&basepoint, &per_commitment_point);
    assert_eq!(
        localpubkey,
        pubkey("0235f2dbfaa89b57ec7b055afe29849ef7ddfeb1cefdb9ebdc43f5494984db29e5"),
    );
}

#[test]
fn derive_privkey_from_basepoint_secret() {
    let basepoint_secret =
        privkey("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let per_commitment_point =
        pubkey("025f7117a78150fe2ef97db7cfc83bd57b2e2c0d0dd25eaf467a4a1c2a45ce1486");
    let localprivkey = derive_privkey(&basepoint_secret, &per_commitment_point);
    assert_eq!(
        localprivkey,
        privkey("cbced912d3b21bf196a766651e436aff192362621ce317704ea2f75d87e7be0f"),
    );
}

#[test]
fn derive_revocation_pubkey_from_basepoint() {
    let revocation_basepoint =
        pubkey("036d6caac248af96f6afa7f904f550253a0f3ef3f5aa2fe6838a95b216691468e2");
    let per_commitment_point =
        pubkey("025f7117a78150fe2ef97db7cfc83bd57b2e2c0d0dd25eaf467a4a1c2a45ce1486");
    let revocationpubkey = derive_revocation_pubkey(&revocation_basepoint, &per_commitment_point);
    assert_eq!(
        revocationpubkey,
        pubkey("02916e326636d19c33f13e8c0c3a03dd157f332f3e99c317c141dd865eb01f8ff0"),
    );
}

fn sample_chan_config(funding_satoshis: u64, channel_type: Features) -> ChannelConfig {
    let secp = Secp256k1::new();
    let opener_pubkey = PublicKey::from_secret_key(&secp, &privkey(OPENER_PRIVKEY));
    let acceptor_pubkey = PublicKey::from_secret_key(&secp, &privkey(ACCEPTOR_PRIVKEY));

    let sample_party = |sample_key: PublicKey| ChannelPartyConfig {
        funding_pubkey: sample_key,
        payment_basepoint: sample_key,
        revocation_basepoint: sample_key,
        delayed_payment_basepoint: sample_key,
        htlc_basepoint: sample_key,
        dust_limit_satoshis: 546,
        to_self_delay: 144,
    };

    ChannelConfig {
        funding_outpoint: OutPoint {
            txid: "8984484a580b825b9972d7adb15050b3ab624ccd731946b3eeddb92f4e7ef6be"
                .parse()
                .expect("valid txid hex"),
            vout: 0,
        },
        funding_satoshis,
        channel_type,
        opener: sample_party(opener_pubkey),
        acceptor: sample_party(acceptor_pubkey),
        minimum_depth: 8,
        announce_channel: true,
    }
}

fn sample_htlc(id: u64, offerer: Side, amount_msat: u64) -> Htlc {
    Htlc {
        id,
        offerer,
        amount_msat,
        cltv_expiry: 500,
        payment_hash: [0; SHA256_HASH_SIZE],
    }
}

/// Asserts a side's commitment balances, feerate, and in-flight HTLCs, in order.
#[track_caller]
fn assert_commitment_state(
    commitments: &ChannelCommitments,
    side: Side,
    opener_balance_msat: u64,
    acceptor_balance_msat: u64,
    feerate_per_kw: u32,
    htlcs: &[Htlc],
) {
    let state = commitments.state(side);
    assert_eq!(state.opener_balance_msat, opener_balance_msat);
    assert_eq!(state.acceptor_balance_msat, acceptor_balance_msat);
    assert_eq!(state.feerate_per_kw, feerate_per_kw);
    assert_eq!(state.htlcs, htlcs);
}

#[test]
fn new_initial_from_funding_msat_overflow() {
    let sample_key = pubkey("03b28f7c5a9d1e4f8c6a7b2d3e9f1048576a1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e");
    let chan_config = sample_chan_config(
        u64::MAX,
        Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]),
    );
    let result = chan_config.new_initial_commitments(0, 15_000, sample_key, sample_key);
    assert!(matches!(result, Err(CommitmentError::FundingMsatOverflow)));
}

#[test]
fn new_initial_from_funding_push_exceeds_funding() {
    let sample_key = pubkey("03b28f7c5a9d1e4f8c6a7b2d3e9f1048576a1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e");
    let chan_config = sample_chan_config(
        1_000,
        Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]),
    );
    let result = chan_config.new_initial_commitments(2_000_000, 15_000, sample_key, sample_key);
    assert!(matches!(result, Err(CommitmentError::PushExceedsFunding)));
}

#[test]
fn opener_balance_after_commitment_cost_total_sat_checks() {
    let feerate_per_kw: u32 = 15_000;
    let legacy = Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]);
    let anchor = Features::from_bits(&[Features::OPTION_ANCHORS]);
    // Legacy fee: 15000 * 724 / 1000 = 10_860 sat
    // Anchor fee: 15000 * 1124 / 1000 = 16_860 sat; anchor_cost = 660 sat

    // Comfortably affordable
    let opener_balance_sat: u64 = 20_000;
    assert_eq!(
        opener_balance_sat.checked_sub(CommitmentCost::new(feerate_per_kw, 0, &legacy).total_sat()),
        Some(9_140),
    );

    // Exact zero opener balance
    let opener_balance_sat: u64 = 10_860;
    assert_eq!(
        opener_balance_sat.checked_sub(CommitmentCost::new(feerate_per_kw, 0, &legacy).total_sat()),
        Some(0),
    );

    // Balance does not cover the fee
    let opener_balance_sat: u64 = 10_000;
    assert_eq!(
        opener_balance_sat.checked_sub(CommitmentCost::new(feerate_per_kw, 0, &legacy).total_sat()),
        None
    );

    // Balance covers the fee but not the anchor outputs
    let opener_balance_sat: u64 = 17_500;
    assert_eq!(
        opener_balance_sat.checked_sub(CommitmentCost::new(feerate_per_kw, 0, &anchor).total_sat()),
        None,
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn commitment_dance_adds_and_resolves_htlc() {
    let secp = Secp256k1::new();
    let privkey1 = privkey(OPENER_PRIVKEY);
    let privkey2 = privkey(ACCEPTOR_PRIVKEY);
    let pubkey1 = PublicKey::from_secret_key(&secp, &privkey1);
    let pubkey2 = PublicKey::from_secret_key(&secp, &privkey2);

    // Set up the channel configuration, initial commitments, and holder
    // identities for the HTLC commitment dance.
    let config = sample_chan_config(
        10_000_000,
        Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]),
    );
    let mut commitments = config
        .new_initial_commitments(3_000_000_000, 253, pubkey1, pubkey2)
        .expect("valid commitment");
    let opener_holder = HolderIdentity {
        side: Side::Opener,
        funding_privkey: privkey1,
        htlc_basepoint_privkey: privkey1,
    };
    let acceptor_holder = HolderIdentity {
        side: Side::Acceptor,
        funding_privkey: privkey2,
        htlc_basepoint_privkey: privkey2,
    };

    let htlc0 = sample_htlc(0, Side::Opener, 2_000_000_000);
    let htlc1 = sample_htlc(1, Side::Opener, 1_000_000_000);
    // A `commitment_signed` creates the counterparty's next commitment: `signer`
    // advances it (updates number and per-commitment point) and signs it, then
    // `verifier` (that counterparty) verifies.
    let commitment_signed = |commitments: &mut ChannelCommitments,
                             signer: &HolderIdentity,
                             verifier: &HolderIdentity,
                             next_per_commitment_point: PublicKey,
                             expected_htlc_sigs: usize| {
        let commitment_number = commitments.state(verifier.side).commitment_number;
        commitments.update_per_commitment_point(verifier.side, next_per_commitment_point);
        commitments.advance_commitment_number(verifier.side);
        assert_eq!(
            commitments.state(verifier.side).per_commitment_point,
            next_per_commitment_point,
        );
        assert_eq!(
            commitments.state(verifier.side).commitment_number,
            commitment_number + 1,
        );
        let (commitment_sig, htlc_sigs) = config.sign_counterparty_commitment(commitments, signer);
        assert_eq!(htlc_sigs.len(), expected_htlc_sigs);
        assert!(config.verify_counterparty_signatures(
            commitments,
            verifier,
            &commitment_sig,
            &htlc_sigs,
        ));
    };

    // Opener sends two `update_add_htlc`, an `update_fee`, and
    // `commitment_signed`, committing the HTLCs and the new feerate to the
    // acceptor's commitment #1.
    commitments
        .add_htlc(Side::Acceptor, htlc0)
        .expect("balance covers HTLC");
    commitments
        .add_htlc(Side::Acceptor, htlc1)
        .expect("balance covers HTLC");
    commitments.update_fee(Side::Acceptor, 500);
    assert_commitment_state(
        &commitments,
        Side::Acceptor,
        4_000_000_000,
        3_000_000_000,
        500,
        &[htlc0, htlc1],
    );
    commitment_signed(
        &mut commitments,
        &opener_holder,
        &acceptor_holder,
        pubkey1, // Rotate the pubkeys to verify that PCP is updated.
        2,
    );

    // Acceptor replies with `commitment_signed`, committing the same to the
    // opener's commitment #1.
    commitments
        .add_htlc(Side::Opener, htlc0)
        .expect("balance covers HTLC");
    commitments
        .add_htlc(Side::Opener, htlc1)
        .expect("balance covers HTLC");
    commitments.update_fee(Side::Opener, 500);
    assert_commitment_state(
        &commitments,
        Side::Opener,
        4_000_000_000,
        3_000_000_000,
        500,
        &[htlc0, htlc1],
    );
    commitment_signed(
        &mut commitments,
        &acceptor_holder,
        &opener_holder,
        pubkey2, // Rotate the pubkeys to verify that PCP is updated.
        2,
    );

    // The acceptor received both of the opener's HTLCs: it fulfills HTLC 0
    // (crediting itself) and fails HTLC 1 (refunding the opener). Its
    // `commitment_signed` resolves both on the opener's commitment #2.
    commitments
        .fulfill_htlc(Side::Opener, 0, Side::Opener)
        .expect("HTLC 0 is in-flight");
    commitments
        .fail_htlc(Side::Opener, 1, Side::Opener)
        .expect("HTLC 1 is in-flight");
    assert_commitment_state(
        &commitments,
        Side::Opener,
        5_000_000_000,
        5_000_000_000,
        500,
        &[],
    );
    commitment_signed(
        &mut commitments,
        &acceptor_holder,
        &opener_holder,
        pubkey1, // Rotate the pubkeys to verify that PCP is updated.
        0,
    );

    // Opener's reply resolves both on the acceptor's commitment #2.
    commitments
        .fulfill_htlc(Side::Acceptor, 0, Side::Opener)
        .expect("HTLC 0 is in-flight");
    commitments
        .fail_htlc(Side::Acceptor, 1, Side::Opener)
        .expect("HTLC 1 is in-flight");
    assert_commitment_state(
        &commitments,
        Side::Acceptor,
        5_000_000_000,
        5_000_000_000,
        500,
        &[],
    );
    commitment_signed(
        &mut commitments,
        &opener_holder,
        &acceptor_holder,
        pubkey2, // Rotate the pubkeys to verify that PCP is updated.
        0,
    );
}

#[test]
fn add_htlc_exceeds_offerer_balance() {
    let sample_key = pubkey("03b28f7c5a9d1e4f8c6a7b2d3e9f1048576a1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e");
    let chan_config = sample_chan_config(
        10_000_000,
        Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]),
    );
    let mut commitments = chan_config
        .new_initial_commitments(3_000_000_000, 253, sample_key, sample_key)
        .expect("valid commitment");
    // One commitment is enough: both share the same HTLC logic, and the dance
    // test covers both commitments.

    // HTLC exceeds the opener's balance by one msat
    let result = commitments.add_htlc(Side::Opener, sample_htlc(0, Side::Opener, 7_000_000_001));
    assert!(matches!(result, Err(CommitmentError::HtlcExceedsBalance)));
    assert_commitment_state(
        &commitments,
        Side::Opener,
        7_000_000_000,
        3_000_000_000,
        253,
        &[],
    );
}

#[test]
fn add_htlc_exactly_offerer_balance() {
    let sample_key = pubkey("03b28f7c5a9d1e4f8c6a7b2d3e9f1048576a1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e");
    let chan_config = sample_chan_config(
        10_000_000,
        Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]),
    );
    let mut commitments = chan_config
        .new_initial_commitments(3_000_000_000, 253, sample_key, sample_key)
        .expect("valid commitment");
    // One commitment is enough: both share the same HTLC logic, and the dance
    // test covers both commitments.

    // HTLC spends the opener's entire balance, leaving it at zero
    let htlc = sample_htlc(0, Side::Opener, 7_000_000_000);
    commitments
        .add_htlc(Side::Opener, htlc)
        .expect("balance covers HTLC");
    assert_commitment_state(&commitments, Side::Opener, 0, 3_000_000_000, 253, &[htlc]);
}

#[test]
fn resolve_htlc_unknown_id() {
    let sample_key = pubkey("03b28f7c5a9d1e4f8c6a7b2d3e9f1048576a1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e");
    let chan_config = sample_chan_config(
        10_000_000,
        Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]),
    );
    let mut commitments = chan_config
        .new_initial_commitments(3_000_000_000, 253, sample_key, sample_key)
        .expect("valid commitment");
    // One commitment is enough: both share the same HTLC logic, and the dance
    // test covers both commitments.

    let htlc = sample_htlc(0, Side::Opener, 1_000_000_000);
    commitments
        .add_htlc(Side::Opener, htlc)
        .expect("balance covers HTLC");

    // Resolving id 1 while only id 0 is in flight
    let result = commitments.fulfill_htlc(Side::Opener, 1, Side::Opener);
    assert!(matches!(result, Err(CommitmentError::HtlcNotFound)));
    let result = commitments.fail_htlc(Side::Opener, 1, Side::Opener);
    assert!(matches!(result, Err(CommitmentError::HtlcNotFound)));
    assert_commitment_state(
        &commitments,
        Side::Opener,
        6_000_000_000,
        3_000_000_000,
        253,
        &[htlc],
    );
}

#[test]
fn resolve_htlc_matches_id_and_offerer() {
    let sample_key = pubkey("03b28f7c5a9d1e4f8c6a7b2d3e9f1048576a1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e");
    let chan_config = sample_chan_config(
        10_000_000,
        Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]),
    );
    let mut commitments = chan_config
        .new_initial_commitments(3_000_000_000, 253, sample_key, sample_key)
        .expect("valid commitment");
    // One commitment is enough: both share the same HTLC logic, and the dance
    // test covers both commitments.

    // Both offerers use ids 0 and 1, each debiting only its own balance. The
    // opener's HTLCs are added first, so a lookup that ignores the offerer
    // would find them instead of the acceptor's
    let opener_htlc0 = sample_htlc(0, Side::Opener, 2_000_000_000);
    let opener_htlc1 = sample_htlc(1, Side::Opener, 1_000_000_000);
    let acceptor_htlc0 = sample_htlc(0, Side::Acceptor, 500_000_000);
    let acceptor_htlc1 = sample_htlc(1, Side::Acceptor, 250_000_000);
    for htlc in [opener_htlc0, opener_htlc1, acceptor_htlc0, acceptor_htlc1] {
        commitments
            .add_htlc(Side::Opener, htlc)
            .expect("balance covers HTLC");
    }
    assert_commitment_state(
        &commitments,
        Side::Opener,
        4_000_000_000,
        2_250_000_000,
        253,
        &[opener_htlc0, opener_htlc1, acceptor_htlc0, acceptor_htlc1],
    );

    // Fulfilling the acceptor's id 0 credits the opener, and failing its id 1
    // refunds the acceptor, leaving the opener's ids 0 and 1 in flight
    commitments
        .fulfill_htlc(Side::Opener, 0, Side::Acceptor)
        .expect("acceptor's HTLC 0 is in-flight");
    commitments
        .fail_htlc(Side::Opener, 1, Side::Acceptor)
        .expect("acceptor's HTLC 1 is in-flight");
    assert_commitment_state(
        &commitments,
        Side::Opener,
        4_500_000_000,
        2_500_000_000,
        253,
        &[opener_htlc0, opener_htlc1],
    );
}

#[test]
fn verify_rejects_invalid_htlc_signatures() {
    let secp = Secp256k1::new();
    let opener_privkey = privkey(OPENER_PRIVKEY);
    let acceptor_privkey = privkey(ACCEPTOR_PRIVKEY);
    let opener_pubkey = PublicKey::from_secret_key(&secp, &opener_privkey);
    let acceptor_pubkey = PublicKey::from_secret_key(&secp, &acceptor_privkey);

    // Set up the channel configuration, initial commitments, and holder
    // identities for the signature verification checks.
    let config = sample_chan_config(
        10_000_000,
        Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]),
    );
    let mut commitments = config
        .new_initial_commitments(3_000_000_000, 253, opener_pubkey, acceptor_pubkey)
        .expect("valid commitment");
    commitments
        .add_htlc(Side::Opener, sample_htlc(0, Side::Opener, 2_000_000_000))
        .expect("balance covers HTLC");
    commitments
        .add_htlc(Side::Opener, sample_htlc(1, Side::Opener, 1_000_000_000))
        .expect("balance covers HTLC");
    let opener_holder = HolderIdentity {
        side: Side::Opener,
        funding_privkey: opener_privkey,
        htlc_basepoint_privkey: opener_privkey,
    };
    let acceptor_holder = HolderIdentity {
        side: Side::Acceptor,
        funding_privkey: acceptor_privkey,
        htlc_basepoint_privkey: acceptor_privkey,
    };

    // The acceptor signs the opener's commitment, and the opener verifies the
    // commitment and its HTLC signatures.
    let (commitment_sig, htlc_sigs) =
        config.sign_counterparty_commitment(&commitments, &acceptor_holder);
    let verify = |htlc_sigs: &[Signature]| {
        config.verify_counterparty_signatures(
            &commitments,
            &opener_holder,
            &commitment_sig,
            htlc_sigs,
        )
    };
    assert_eq!(htlc_sigs.len(), 2);
    assert!(verify(&htlc_sigs), "valid HTLC signatures rejected");
    assert!(!verify(&[htlc_sigs[0]]), "missing HTLC signature accepted");
    assert!(
        !verify(&[htlc_sigs[0], htlc_sigs[1], htlc_sigs[1]]),
        "extra HTLC signature accepted"
    );
    assert!(
        !verify(&[htlc_sigs[1], htlc_sigs[0]]),
        "out-of-order HTLC signatures accepted"
    );

    let wrong_htlc_key_holder = HolderIdentity {
        htlc_basepoint_privkey: opener_privkey,
        ..acceptor_holder
    };
    let (_, wrong_htlc_sigs) =
        config.sign_counterparty_commitment(&commitments, &wrong_htlc_key_holder);
    assert!(
        !verify(&wrong_htlc_sigs),
        "HTLC signatures from the wrong key accepted"
    );
}

#[test]
fn needs_per_commitment_point_for_nondust_htlc() {
    let sample_key = pubkey("03b28f7c5a9d1e4f8c6a7b2d3e9f1048576a1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e");
    let legacy = Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]);
    let chan_config = sample_chan_config(10_000_000, legacy.clone());
    let mut commitments = chan_config
        .new_initial_commitments(0, 253, sample_key, sample_key)
        .expect("valid commitment");
    // Without a push the acceptor's commitment has no `to_local` output, so
    // only its HTLC outputs need the per-commitment point. An HTLC offered by
    // the opener is received on the acceptor's commitment, so it is trimmed
    // below the acceptor's dust limit plus the HTLC-success tx fee.
    let threshold_msat =
        (chan_config.acceptor.dust_limit_satoshis + htlc_tx_fee_sat(253, &legacy, false)) * 1000;

    // An HTLC one msat below the dust limit after the HTLC-success fee is trimmed
    commitments
        .add_htlc(
            Side::Acceptor,
            sample_htlc(0, Side::Opener, threshold_msat - 1),
        )
        .expect("balance covers HTLC");
    assert!(!chan_config.needs_per_commitment_point(commitments.state(Side::Acceptor)));

    // An HTLC at the dust limit after the HTLC-success fee is an output
    commitments
        .add_htlc(Side::Acceptor, sample_htlc(1, Side::Opener, threshold_msat))
        .expect("balance covers HTLC");
    assert!(chan_config.needs_per_commitment_point(commitments.state(Side::Acceptor)));
}

#[test]
fn needs_per_commitment_point_for_acceptor_to_local() {
    let sample_key = pubkey("03b28f7c5a9d1e4f8c6a7b2d3e9f1048576a1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e");
    let mut chan_config = sample_chan_config(
        10_000_000,
        Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]),
    );
    // A dust limit distinct from the opener's, so only the acceptor's own one
    // is the trim threshold.
    chan_config.acceptor.dust_limit_satoshis = 1_000;
    // The acceptor pays no fee, so its `to_local` output is trimmed exactly
    // below its dust limit.
    let dust_limit_msat = chan_config.acceptor.dust_limit_satoshis * 1000;

    // `to_local` one msat below the dust limit is trimmed
    let commitments = chan_config
        .new_initial_commitments(dust_limit_msat - 1, 253, sample_key, sample_key)
        .expect("valid commitment");
    assert!(!chan_config.needs_per_commitment_point(commitments.state(Side::Acceptor)));

    // `to_local` at the dust limit is an output
    let commitments = chan_config
        .new_initial_commitments(dust_limit_msat, 253, sample_key, sample_key)
        .expect("valid commitment");
    assert!(chan_config.needs_per_commitment_point(commitments.state(Side::Acceptor)));
}

#[test]
fn needs_per_commitment_point_for_opener_to_local() {
    let sample_key = pubkey("03b28f7c5a9d1e4f8c6a7b2d3e9f1048576a1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e");
    let legacy = Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]);
    let funding_satoshis = 10_000_000;
    let chan_config = sample_chan_config(funding_satoshis, legacy.clone());
    // The opener pays the fee, so its `to_local` output is trimmed below its
    // dust limit plus the fee of a commitment with no HTLC outputs.
    let commitment_cost = CommitmentCost::new(253, 0, &legacy).total_sat();
    let threshold_msat = (chan_config.opener.dust_limit_satoshis + commitment_cost) * 1000;
    let push_msat_leaving = |opener_msat: u64| funding_satoshis * 1000 - opener_msat;

    // `to_local` one msat below the dust limit after the fee is trimmed
    let commitments = chan_config
        .new_initial_commitments(
            push_msat_leaving(threshold_msat - 1),
            253,
            sample_key,
            sample_key,
        )
        .expect("valid commitment");
    assert!(!chan_config.needs_per_commitment_point(commitments.state(Side::Opener)));

    // `to_local` at the dust limit after the fee is an output
    let commitments = chan_config
        .new_initial_commitments(
            push_msat_leaving(threshold_msat),
            253,
            sample_key,
            sample_key,
        )
        .expect("valid commitment");
    assert!(chan_config.needs_per_commitment_point(commitments.state(Side::Opener)));
}
