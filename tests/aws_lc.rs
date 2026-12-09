//! `MlKem1024P384AwsLc` against `MlKem1024P384`: the two P-384 backends must
//! give the same keys, encapsulated keys and shared secrets, and each must
//! open what the other sealed.

#![cfg(feature = "aws-lc")]

use core::convert::Infallible;

use hpke_ng::*;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rand_core::{TryCryptoRng, TryRng};

type A = MlKem1024P384;
type B = MlKem1024P384AwsLc;
type Suite<K> = Hpke<K, HkdfSha384, Aes256Gcm>;

/// Replays a fixed byte string as randomness.
struct SeedRng<'a>(&'a [u8]);

impl TryRng for SeedRng<'_> {
	type Error = Infallible;

	fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
		let mut b = [0u8; 4];
		self.try_fill_bytes(&mut b)?;
		Ok(u32::from_le_bytes(b))
	}

	fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
		let mut b = [0u8; 8];
		self.try_fill_bytes(&mut b)?;
		Ok(u64::from_le_bytes(b))
	}

	fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
		let (head, tail) = self.0.split_at(dst.len());
		dst.copy_from_slice(head);
		self.0 = tail;
		Ok(())
	}
}

impl TryCryptoRng for SeedRng<'_> {}

#[test]
fn backends_agree_byte_for_byte() {
	let mut prng = ChaCha20Rng::seed_from_u64(0x0000_A15C);
	for iter in 0..3 {
		let mut ikm = [0u8; 64];
		prng.fill_bytes(&mut ikm);
		let (sk_a, pk_a) = A::derive_key_pair(&ikm).unwrap();
		let (sk_b, pk_b) = B::derive_key_pair(&ikm).unwrap();
		assert_eq!(pk_a.as_ref(), pk_b.as_ref(), "pk (iter {iter})");
		assert_eq!(
			A::sk_to_bytes(&sk_a).as_slice(),
			B::sk_to_bytes(&sk_b).as_slice(),
			"sk (iter {iter})",
		);

		let mut randomness = [0u8; 80];
		prng.fill_bytes(&mut randomness);
		let (ss_a, enc_a) = A::encap(&mut SeedRng(&randomness), &pk_a).unwrap();
		let (ss_b, enc_b) = B::encap(&mut SeedRng(&randomness), &pk_b).unwrap();
		assert_eq!(enc_a.as_ref(), enc_b.as_ref(), "enc (iter {iter})");
		assert_eq!(ss_a.as_ref(), ss_b.as_ref(), "ss (iter {iter})");
	}
}

#[test]
fn backends_open_each_other() {
	let mut prng = ChaCha20Rng::seed_from_u64(0x0000_A15D);
	let (info, aad, pt) = (b"info", b"aad", b"cross-backend plaintext");
	for _ in 0..3 {
		let (sk_a, pk_a) = A::generate(&mut prng).unwrap();
		let sk_b = B::sk_from_bytes(&A::sk_to_bytes(&sk_a)).unwrap();
		let pk_b = B::pk_from_bytes(pk_a.as_ref()).unwrap();

		let (enc, ct) = Suite::<A>::seal_base(&mut prng, &pk_a, info, aad, pt).unwrap();
		let enc = B::enc_from_bytes(enc.as_ref()).unwrap();
		assert_eq!(
			Suite::<B>::open_base(&enc, &sk_b, info, aad, &ct).unwrap(),
			pt
		);

		let (enc, ct) = Suite::<B>::seal_base(&mut prng, &pk_b, info, aad, pt).unwrap();
		let enc = A::enc_from_bytes(enc.as_ref()).unwrap();
		assert_eq!(
			Suite::<A>::open_base(&enc, &sk_a, info, aad, &ct).unwrap(),
			pt
		);
	}
}
