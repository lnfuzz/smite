//! Descriptions of BOLT messages for logging.

use smite::bolt::{Message, MessageType};

/// Returns a message description in the following format:
///   `<name>(<type>): <field>=<value>, ...`
///
/// Fields that are valuable for debugging are included. The message's channel
/// ID is always included if present, as well as these per-message fields:
/// - `funding_created`: `funding_outpoint`
/// - `channel_ready`: `alias` if present
/// - `shutdown`: `scriptpubkey`
/// - `update_add_htlc`: `id`, `amount_msat`, `payment_hash`, `cltv_expiry`
/// - `update_fulfill_htlc`: `id`, `payment_preimage`
/// - `update_fail_htlc`: `id`
/// - `update_fail_malformed_htlc`: `id`, `failure_code` in hex
/// - `update_fee`: `feerate_per_kw`
/// - `commitment_signed`: `num_htlcs`
/// - `error`, `warning`, `tx_abort`: `data`, quoted and escaped
#[must_use]
pub fn describe(msg: &Message) -> String {
    let fields: Vec<String> = channel_id_field(msg)
        .into_iter()
        .chain(details(msg))
        .collect();
    if fields.is_empty() {
        msg.to_string()
    } else {
        format!("{msg}: {}", fields.join(", "))
    }
}

/// The same as [`describe`] but for encoded messages. Messages that don't
/// decode properly have one of the following formats:
/// - `<name>(<type>) (undecodable)`
/// - `<length>-byte message without a type`
#[must_use]
pub fn describe_encoded(msg: &[u8]) -> String {
    if let Ok(decoded) = Message::decode(msg) {
        return describe(&decoded);
    }
    match msg.first_chunk::<2>() {
        Some(ty) => format!(
            "{} (undecodable)",
            MessageType::from_u16(u16::from_be_bytes(*ty))
        ),
        None => format!("{}-byte message without a type", msg.len()),
    }
}

/// Returns the `temporary_channel_id` or `channel_id` field of `msg`, if it has
/// one.
fn channel_id_field(msg: &Message) -> Option<String> {
    let id = msg.channel_id()?;
    let name = match msg {
        Message::OpenChannel(_)
        | Message::AcceptChannel(_)
        | Message::FundingCreated(_)
        | Message::OpenChannel2(_)
        | Message::AcceptChannel2(_) => "temporary_channel_id",
        _ => "channel_id",
    };
    Some(format!("{name}={id}"))
}

/// Returns selected fields for `msg`.
fn details(msg: &Message) -> Vec<String> {
    match msg {
        Message::FundingCreated(fc) => vec![format!(
            "funding_outpoint={}:{}",
            fc.funding_txid, fc.funding_output_index
        )],
        Message::ChannelReady(cr) => cr
            .tlvs
            .short_channel_id
            .map(|alias| format!("alias={alias}"))
            .into_iter()
            .collect(),
        Message::Shutdown(sd) => vec![format!("scriptpubkey={}", hex::encode(&sd.scriptpubkey))],
        Message::UpdateAddHtlc(add) => vec![
            format!("id={}", add.id),
            format!("amount_msat={}", add.amount_msat),
            format!("payment_hash={}", hex::encode(add.payment_hash)),
            format!("cltv_expiry={}", add.cltv_expiry),
        ],
        Message::UpdateFulfillHtlc(uf) => vec![
            format!("id={}", uf.id),
            format!("payment_preimage={}", hex::encode(uf.payment_preimage)),
        ],
        Message::UpdateFailHtlc(uf) => vec![format!("id={}", uf.id)],
        Message::UpdateFailMalformedHtlc(ufm) => vec![
            format!("id={}", ufm.id),
            format!("failure_code={:#06x}", ufm.failure_code),
        ],
        Message::UpdateFee(fee) => vec![format!("feerate_per_kw={}", fee.feerate_per_kw)],
        Message::CommitmentSigned(cs) => {
            vec![format!("num_htlcs={}", cs.htlc_signatures.len())]
        }
        Message::Error(e) => vec![data_field(&e.data)],
        Message::Warning(w) => vec![data_field(&w.data)],
        Message::TxAbort(a) => vec![data_field(&a.data)],
        _ => Vec::new(),
    }
}

/// Returns the escaped `data` field of an `error`, `warning` or `tx_abort`.
fn data_field(data: &[u8]) -> String {
    format!("data={:?}", String::from_utf8_lossy(data))
}

#[cfg(test)]
mod tests {
    use super::{describe, describe_encoded};
    use bitcoin::Txid;
    use bitcoin::hashes::{Hash, sha256};
    use bitcoin::secp256k1::ecdsa::Signature;
    use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
    use smite::bolt::{
        CHANNEL_ID_SIZE, COMPACT_SIGNATURE_SIZE, ChannelId, ChannelReady, ChannelReadyTlvs,
        CommitmentSigned, CommitmentSignedTlvs, Error, FundingCreated, Message,
        PAYMENT_ONION_PACKET_SIZE, Ping, SHA256_HASH_SIZE, ShortChannelId, Shutdown, TXID_SIZE,
        TxAbort, UpdateAddHtlc, UpdateAddHtlcTlvs, UpdateFailHtlc, UpdateFailHtlcTlvs,
        UpdateFailMalformedHtlc, UpdateFee, UpdateFulfillHtlc, UpdateFulfillHtlcTlvs, Warning,
    };

    const CHANNEL_ID: ChannelId = ChannelId::new([0x11; CHANNEL_ID_SIZE]);

    /// `CHANNEL_ID` in hex.
    fn channel_id_hex() -> String {
        "11".repeat(CHANNEL_ID_SIZE)
    }

    fn shutdown() -> Message {
        Message::Shutdown(Shutdown {
            channel_id: CHANNEL_ID,
            scriptpubkey: vec![0x00, 0x14, 0xab],
        })
    }

    fn channel_ready(alias: Option<ShortChannelId>) -> Message {
        let secret = SecretKey::from_slice(&[0x22; 32]).expect("valid secret key");
        Message::ChannelReady(ChannelReady {
            channel_id: CHANNEL_ID,
            second_per_commitment_point: PublicKey::from_secret_key(&Secp256k1::new(), &secret),
            tlvs: ChannelReadyTlvs {
                short_channel_id: alias,
            },
        })
    }

    #[test]
    fn describes_channel_and_details() {
        assert_eq!(
            describe(&shutdown()),
            format!(
                "shutdown(38): channel_id={}, scriptpubkey=0014ab",
                channel_id_hex()
            )
        );
    }

    #[test]
    fn describes_temporary_channel_id() {
        let created = Message::FundingCreated(FundingCreated {
            temporary_channel_id: CHANNEL_ID,
            funding_txid: Txid::from_byte_array([0x44; TXID_SIZE]),
            funding_output_index: 1,
            signature: Signature::from_compact(&[0x00; COMPACT_SIGNATURE_SIZE])
                .expect("zero bytes parse as a signature"),
        });
        assert_eq!(
            describe(&created),
            format!(
                "funding_created(34): temporary_channel_id={}, funding_outpoint={}:1",
                channel_id_hex(),
                "44".repeat(TXID_SIZE)
            )
        );
    }

    #[test]
    fn describes_htlc_fields() {
        let add = Message::UpdateAddHtlc(UpdateAddHtlc {
            channel_id: CHANNEL_ID,
            id: 3,
            amount_msat: 5000,
            payment_hash: [0x33; SHA256_HASH_SIZE],
            cltv_expiry: 144,
            onion_routing_packet: [0x00; PAYMENT_ONION_PACKET_SIZE],
            tlvs: UpdateAddHtlcTlvs::default(),
        });
        assert_eq!(
            describe(&add),
            format!(
                "update_add_htlc(128): channel_id={}, id=3, amount_msat=5000, \
                 payment_hash={}, cltv_expiry=144",
                channel_id_hex(),
                "33".repeat(SHA256_HASH_SIZE)
            )
        );
    }

    #[test]
    fn describes_htlc_resolution_fields() {
        let channel_id = channel_id_hex();
        assert_eq!(
            describe(&Message::UpdateFulfillHtlc(UpdateFulfillHtlc {
                channel_id: CHANNEL_ID,
                id: 3,
                payment_preimage: [0x44; 32],
                tlvs: UpdateFulfillHtlcTlvs::default(),
            })),
            format!(
                "update_fulfill_htlc(130): channel_id={channel_id}, id=3, payment_preimage={}",
                "44".repeat(32)
            )
        );
        assert_eq!(
            describe(&Message::UpdateFailHtlc(UpdateFailHtlc {
                channel_id: CHANNEL_ID,
                id: 4,
                reason: vec![0x55; 32],
                tlvs: UpdateFailHtlcTlvs::default(),
            })),
            format!("update_fail_htlc(131): channel_id={channel_id}, id=4")
        );
        assert_eq!(
            describe(&Message::UpdateFailMalformedHtlc(UpdateFailMalformedHtlc {
                channel_id: CHANNEL_ID,
                id: 5,
                sha256_of_onion: sha256::Hash::from_byte_array([0x66; SHA256_HASH_SIZE]),
                // BADONION | PERM | 5, `invalid_onion_hmac`.
                failure_code: 0xc005,
            })),
            format!(
                "update_fail_malformed_htlc(135): channel_id={channel_id}, id=5, failure_code=0xc005"
            )
        );
    }

    #[test]
    fn describes_feerate() {
        let fee = Message::UpdateFee(UpdateFee {
            channel_id: CHANNEL_ID,
            feerate_per_kw: 2500,
        });
        assert_eq!(
            describe(&fee),
            format!(
                "update_fee(134): channel_id={}, feerate_per_kw=2500",
                channel_id_hex()
            )
        );
    }

    #[test]
    fn describes_num_htlcs() {
        let commitment_signed = |htlc_count| {
            let signature = Signature::from_compact(&[0x00; COMPACT_SIGNATURE_SIZE])
                .expect("zero bytes parse as a signature");
            Message::CommitmentSigned(CommitmentSigned {
                channel_id: CHANNEL_ID,
                signature,
                htlc_signatures: vec![signature; htlc_count],
                tlvs: CommitmentSignedTlvs::default(),
            })
        };
        assert_eq!(
            describe(&commitment_signed(0)),
            format!(
                "commitment_signed(132): channel_id={}, num_htlcs=0",
                channel_id_hex()
            )
        );
        assert_eq!(
            describe(&commitment_signed(2)),
            format!(
                "commitment_signed(132): channel_id={}, num_htlcs=2",
                channel_id_hex()
            )
        );
    }

    #[test]
    fn describes_alias_only_when_present() {
        assert_eq!(
            describe(&channel_ready(Some(ShortChannelId::new(116, 1, 0)))),
            format!(
                "channel_ready(36): channel_id={}, alias=116x1x0",
                channel_id_hex()
            )
        );
        assert_eq!(
            describe(&channel_ready(None)),
            format!("channel_ready(36): channel_id={}", channel_id_hex())
        );
    }

    #[test]
    fn describes_data_of_error_warning_and_tx_abort() {
        let id = channel_id_hex();
        assert_eq!(
            describe(&Message::Error(Error::for_channel(
                CHANNEL_ID,
                "bad feerate"
            ))),
            format!("error(17): channel_id={id}, data=\"bad feerate\"")
        );
        assert_eq!(
            describe(&Message::Warning(Warning::for_channel(CHANNEL_ID, ""))),
            format!("warning(1): channel_id={id}, data=\"\"")
        );
        assert_eq!(
            describe(&Message::TxAbort(TxAbort::new(CHANNEL_ID, "aborted"))),
            format!("tx_abort(74): channel_id={id}, data=\"aborted\"")
        );
    }

    #[test]
    fn escapes_data() {
        let error = Error::for_channel(CHANNEL_ID, "say \"no\"\nthen\tstop");
        assert_eq!(
            describe(&Message::Error(error)),
            format!(
                "error(17): channel_id={}, data=\"say \\\"no\\\"\\nthen\\tstop\"",
                channel_id_hex()
            )
        );
    }

    #[test]
    fn replaces_invalid_utf8_in_data() {
        let error = Error {
            channel_id: CHANNEL_ID,
            data: vec![b'o', b'k', 0xff],
        };
        assert_eq!(
            describe(&Message::Error(error)),
            format!(
                "error(17): channel_id={}, data=\"ok\u{fffd}\"",
                channel_id_hex()
            )
        );
    }

    #[test]
    fn describes_message_without_fields_by_type() {
        assert_eq!(describe(&Message::Ping(Ping::new(0))), "ping(18)");
    }

    #[test]
    fn describes_encoded_message_like_decoded() {
        assert_eq!(
            describe_encoded(&shutdown().encode()),
            describe(&shutdown())
        );
    }

    #[test]
    fn describes_undecodable_message_by_type() {
        // A shutdown truncated in its channel ID.
        assert_eq!(
            describe_encoded(&[0x00, 0x26, 0x11]),
            "shutdown(38) (undecodable)"
        );
    }

    #[test]
    fn describes_message_too_short_for_a_type_by_length() {
        assert_eq!(describe_encoded(&[0x00]), "1-byte message without a type");
        assert_eq!(describe_encoded(&[]), "0-byte message without a type");
    }
}
