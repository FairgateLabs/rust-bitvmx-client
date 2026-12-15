use bitcoin::{script::read_scriptint_non_minimal, Witness};
use key_manager::winternitz::{self, WinternitzSignature, WinternitzType};

use crate::errors::BitVMXError;

pub fn decode_witness(
    winternitz_message_sizes: Vec<usize>,
    winternitz_type: WinternitzType,
    witness: Witness,
) -> Result<Vec<WinternitzSignature>, BitVMXError> {
    let mut signatures = vec![];

    let mut iter = witness.iter();
    for message_size in winternitz_message_sizes.iter() {
        let message_digits_len = winternitz::message_digits_length(*message_size);
        let checksum_digits_len = winternitz::checksum_length(message_digits_len);
        let winternitz_signature_size = message_digits_len + checksum_digits_len;

        let mut processed = 0;
        let mut hashes = vec![];
        let mut digits = vec![];

        while processed < winternitz_signature_size * 2 {
            // Retrieve hash and digit at a time and ensure not to exceed the chunk size
            if let (Some(hash), Some(hint)) = (iter.next(), iter.next()) {
                let digit = read_digit_hint(hint)
                    .ok_or_else(|| BitVMXError::InvalidWitness(witness.clone()))?;

                hashes.extend_from_slice(hash);
                digits.push(digit);
                processed += 2;
            } else {
                // Witness ran out of elements before completing the signature
                return Err(BitVMXError::InvalidWitness(witness.clone()));
            }
        }

        let signature = WinternitzSignature::from_hashes_and_digits(
            hashes.as_slice(),
            digits.as_slice(),
            message_digits_len,
            winternitz_type,
        )?;

        signatures.push(signature);
    }

    Ok(signatures)
}

// Reads a digit hint like the on-chain check: a script number of up to 4 bytes, capped by OP_MIN
fn read_digit_hint(hint: &[u8]) -> Option<u8> {
    let value = read_scriptint_non_minimal(hint).ok()?;
    if value < 0 {
        return None;
    }
    Some(value.min(winternitz::W as i64) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signature_digits_len(message_size: usize) -> usize {
        let message_digits_len = winternitz::message_digits_length(message_size);
        message_digits_len + winternitz::checksum_length(message_digits_len)
    }

    fn dummy_hashes_and_digits(count: usize, hash_size: usize) -> (Vec<Vec<u8>>, Vec<u8>) {
        let hashes = (0..count).map(|i| vec![i as u8 + 1; hash_size]).collect();
        let digits = (0..count).map(|i| (i % 16) as u8).collect();
        (hashes, digits)
    }

    fn build_witness(hashes: &[Vec<u8>], digits: &[u8]) -> Witness {
        let mut witness = Witness::new();
        for (hash, digit) in hashes.iter().zip(digits.iter()) {
            witness.push(hash);
            witness.push([*digit]);
        }
        witness
    }

    #[test]
    fn test_decode_single_message_hash160() {
        let message_size = 1;
        let digits_len = signature_digits_len(message_size);
        let (hashes, digits) = dummy_hashes_and_digits(digits_len, 20);
        let witness = build_witness(&hashes, &digits);

        let signatures =
            decode_witness(vec![message_size], WinternitzType::HASH160, witness).unwrap();

        assert_eq!(signatures.len(), 1);
        assert_eq!(signatures[0].to_hashes(), hashes);
        assert_eq!(signatures[0].checksummed_message_digits(), digits);
        assert_eq!(
            signatures[0].message_length(),
            winternitz::message_digits_length(message_size)
        );
    }

    #[test]
    fn test_decode_single_message_sha256() {
        let message_size = 4;
        let digits_len = signature_digits_len(message_size);
        let (hashes, digits) = dummy_hashes_and_digits(digits_len, 32);
        let witness = build_witness(&hashes, &digits);

        let signatures =
            decode_witness(vec![message_size], WinternitzType::SHA256, witness).unwrap();

        assert_eq!(signatures.len(), 1);
        assert_eq!(signatures[0].to_hashes(), hashes);
        assert_eq!(signatures[0].checksummed_message_digits(), digits);
    }

    #[test]
    fn test_decode_multiple_messages() {
        let message_sizes = vec![1, 2];
        let mut witness = Witness::new();
        let mut expected = vec![];

        for (i, message_size) in message_sizes.iter().enumerate() {
            let digits_len = signature_digits_len(*message_size);
            let (hashes, digits) = dummy_hashes_and_digits(digits_len, 20);
            for (hash, digit) in hashes.iter().zip(digits.iter()) {
                witness.push(hash);
                witness.push([*digit]);
            }
            expected.push((hashes, digits, i));
        }

        let signatures = decode_witness(message_sizes, WinternitzType::HASH160, witness).unwrap();

        assert_eq!(signatures.len(), 2);
        for (signature, (hashes, digits, _)) in signatures.iter().zip(expected.iter()) {
            assert_eq!(&signature.to_hashes(), hashes);
            assert_eq!(&signature.checksummed_message_digits(), digits);
        }
    }

    #[test]
    fn test_decode_empty_digit_defaults_to_zero() {
        let message_size = 1;
        let digits_len = signature_digits_len(message_size);
        let (hashes, _) = dummy_hashes_and_digits(digits_len, 20);

        // Push empty digit elements: decoder must treat them as digit 0
        let mut witness = Witness::new();
        for hash in hashes.iter() {
            witness.push(hash);
            witness.push([]);
        }

        let signatures =
            decode_witness(vec![message_size], WinternitzType::HASH160, witness).unwrap();

        assert_eq!(signatures.len(), 1);
        assert_eq!(
            signatures[0].checksummed_message_digits(),
            vec![0u8; digits_len]
        );
    }

    #[test]
    fn test_decode_wrong_hash_size_fails() {
        let message_size = 1;
        let digits_len = signature_digits_len(message_size);
        // 20-byte hashes are not valid for SHA256 (expects 32-byte hashes)
        let (hashes, digits) = dummy_hashes_and_digits(digits_len, 20);
        let witness = build_witness(&hashes, &digits);

        let result = decode_witness(vec![message_size], WinternitzType::SHA256, witness);

        assert!(matches!(result, Err(BitVMXError::WinternitzError(_))));
    }

    #[test]
    fn test_decode_empty_witness_fails() {
        let result = decode_witness(vec![1], WinternitzType::HASH160, Witness::new());

        assert!(matches!(result, Err(BitVMXError::InvalidWitness(_))));
    }

    #[test]
    fn test_decode_truncated_witness_fails() {
        let message_size = 1;
        let digits_len = signature_digits_len(message_size);
        let (hashes, digits) = dummy_hashes_and_digits(digits_len, 20);
        // Drop the last (hash, digit) pair
        let witness = build_witness(&hashes[..digits_len - 1], &digits[..digits_len - 1]);

        let result = decode_witness(vec![message_size], WinternitzType::HASH160, witness);

        assert!(matches!(result, Err(BitVMXError::InvalidWitness(_))));
    }

    fn signed_message() -> (Vec<u8>, WinternitzSignature) {
        let message = vec![0xF3, 0x3F, 0xAF, 0x00, 0xFF, 0x12, 0x34, 0x56];
        let message_digits = winternitz::message_digits_length(message.len());
        let private_key = winternitz::Winternitz::new()
            .generate_private_key(
                b"test_master_secret_key_32_bytes",
                WinternitzType::HASH160,
                message_digits,
                winternitz::checksum_length(message_digits),
                0,
            )
            .unwrap();
        let signature = winternitz::Winternitz::new().sign_message(
            message_digits,
            &winternitz::to_checksummed_message(&message),
            &private_key,
        );
        (message, signature)
    }

    type HintEncoding = Box<dyn Fn(u8) -> Vec<u8>>;

    fn witness_with_hints(
        signature: &WinternitzSignature,
        hint: impl Fn(u8) -> Vec<u8>,
    ) -> Witness {
        let mut witness = Witness::new();
        for (hash, digit) in signature
            .to_hashes()
            .iter()
            .zip(signature.checksummed_message_digits())
        {
            witness.push(hash);
            witness.push(hint(digit));
        }
        witness
    }

    // The hint the protocol builder pushes
    fn minimal_hint(digit: u8) -> Vec<u8> {
        if digit == 0 {
            vec![]
        } else {
            vec![digit]
        }
    }

    #[test]
    fn test_decode_reads_hints_like_the_script() {
        let (message, signature) = signed_message();
        let max = winternitz::W as u8;
        let encodings: Vec<(&str, HintEncoding)> = vec![
            ("minimal", Box::new(minimal_hint)),
            (
                "maximum digit as 16",
                Box::new(move |digit| {
                    if digit == max {
                        vec![16]
                    } else {
                        minimal_hint(digit)
                    }
                }),
            ),
            (
                "maximum digit as 255",
                Box::new(move |digit| {
                    if digit == max {
                        vec![0xff, 0x00]
                    } else {
                        minimal_hint(digit)
                    }
                }),
            ),
            (
                "every digit in two bytes",
                Box::new(|digit| vec![digit, 0x00]),
            ),
            (
                "zero as negative zero",
                Box::new(|digit| if digit == 0 { vec![0x80] } else { vec![digit] }),
            ),
        ];

        for (name, hint) in encodings {
            let witness = witness_with_hints(&signature, hint);

            let decoded = decode_witness(vec![message.len()], WinternitzType::HASH160, witness)
                .unwrap_or_else(|error| panic!("{name}: {error:?}"));

            assert_eq!(decoded[0].message_bytes(), message, "{name}");
            assert_eq!(
                decoded[0].checksummed_message_digits(),
                signature.checksummed_message_digits(),
                "{name}"
            );
        }
    }

    #[test]
    fn test_decode_rejects_hints_the_script_rejects() {
        let (message, signature) = signed_message();

        let negative = witness_with_hints(&signature, |digit| {
            if digit == 3 {
                vec![0x83]
            } else {
                minimal_hint(digit)
            }
        });
        let too_long = witness_with_hints(&signature, |digit| vec![digit, 0, 0, 0, 0]);

        for witness in [negative, too_long] {
            assert!(matches!(
                decode_witness(vec![message.len()], WinternitzType::HASH160, witness),
                Err(BitVMXError::InvalidWitness(_))
            ));
        }
    }
}
