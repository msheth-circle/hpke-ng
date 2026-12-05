//! Known-answer tests for the post-quantum KEMs against the official draft
//! vectors.
//!
//! Sources:
//!
//! - `tests/test_vectors_hpke_pq.json`: the rows of `test-vectors.json` from
//!   <https://github.com/hpkewg/hpke-pq> at tag `draft-ietf-hpke-pq-05`
//!   (commit `6433c8f`) whose KEM, KDF and AEAD this crate implements. These
//!   are the full-HPKE vectors of draft-ietf-hpke-pq-05 Appendix A.
//! - `tests/test_vectors_mlkem1024_p384.json`: the `mlkem1024_p384` entries of
//!   `test-vectors.json` from
//!   <https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems> at commit
//!   `e76e193`. These are the KEM-level vectors of
//!   draft-irtf-cfrg-concrete-hybrid-kems-04 Appendix B.3.
//!
//! Both sets are driven through the public API with a fixed-output RNG, so
//! this needs no `hazmat-` feature. A vector's randomness only reproduces its
//! outputs if the KEM consumes exactly that randomness in the specified order
//! (draft-irtf-cfrg-hybrid-kems Appendix A: PQ part first), so the RNG must be
//! drained exactly.

#![cfg(feature = "pq")]
#![allow(non_snake_case)]

use core::convert::Infallible;

use hpke_ng::kem::dh::{DiffieHellman, P384};
use hpke_ng::*;
use rand_core::{TryCryptoRng, TryRng};
use serde::Deserialize;

fn hex_decode(s: &str) -> Vec<u8> {
	hex::decode(s).expect("invalid hex in PQ vector")
}

/// Replays a fixed byte string as randomness. Panics if a caller draws more
/// bytes than the vector supplies; `assert_drained` catches the opposite case.
struct SeedRng<'a>(&'a [u8]);

impl SeedRng<'_> {
	fn assert_drained(&self, what: &str) {
		assert!(
			self.0.is_empty(),
			"{what} left {} bytes of vector randomness unused",
			self.0.len(),
		);
	}
}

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

// ---------------------------------------------------------------------------
// draft-ietf-hpke-pq Appendix A: full HPKE, Base mode.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct HpkePqVector {
	mode: u8,
	kem_id: u16,
	kdf_id: u16,
	aead_id: u16,
	info: String,
	ikmR: String,
	ikmE: String,
	skRm: String,
	pkRm: String,
	enc: String,
	shared_secret: String,
	encryptions: Vec<Encryption>,
	exports: Vec<Export>,
}

#[derive(Deserialize)]
struct Encryption {
	aad: String,
	pt: String,
	ct: String,
}

#[derive(Deserialize)]
struct Export {
	exporter_context: String,
	L: usize,
	exported_value: String,
}

/// Checks one vector end to end. The sender side reproduces `enc` and every
/// ciphertext from `ikmE`, which pins the KEM output, `key`, `base_nonce` and
/// the sequence-number handling; the exports pin `exporter_secret`. The
/// receiver side opens the vector's own ciphertexts.
fn run_hpke_pq_vector<K: Kem, F: Kdf, A: SealingAead>(v: &HpkePqVector) {
	assert_eq!(v.mode, 0, "only Base-mode vectors are vendored");
	let info = hex_decode(&v.info);

	let (sk_r, pk_r) = K::derive_key_pair(&hex_decode(&v.ikmR)).expect("derive R");
	assert_eq!(
		pk_r.as_ref(),
		hex_decode(&v.pkRm).as_slice(),
		"pkRm mismatch"
	);
	assert_eq!(
		K::sk_to_bytes(&sk_r).as_slice(),
		hex_decode(&v.skRm).as_slice(),
		"skRm mismatch",
	);

	// KEM layer alone, so that a KEM failure is distinguishable from a
	// key-schedule one.
	let ikm_e = hex_decode(&v.ikmE);
	let mut rng = SeedRng(&ikm_e);
	let (ss, enc) = K::encap(&mut rng, &pk_r).expect("encap");
	rng.assert_drained("encap");
	assert_eq!(enc.as_ref(), hex_decode(&v.enc).as_slice(), "enc mismatch");
	assert_eq!(
		ss.as_ref(),
		hex_decode(&v.shared_secret).as_slice(),
		"encap shared_secret mismatch",
	);
	let sk_loaded = K::sk_from_bytes(&hex_decode(&v.skRm)).expect("skRm bytes");
	assert_eq!(
		K::decap(&enc, &sk_loaded).expect("decap").as_ref(),
		hex_decode(&v.shared_secret).as_slice(),
		"decap shared_secret mismatch",
	);

	// Sender: same randomness, through the HPKE API.
	let mut rng = SeedRng(&ikm_e);
	let (enc_s, mut sender) =
		Hpke::<K, F, A>::setup_sender_base(&mut rng, &pk_r, &info).expect("setup_sender_base");
	rng.assert_drained("setup_sender_base");
	assert_eq!(
		enc_s.as_ref(),
		enc.as_ref(),
		"setup_sender_base enc mismatch"
	);

	// Receiver: from the vector's `enc`.
	let kat_enc = K::enc_from_bytes(&hex_decode(&v.enc)).expect("enc bytes");
	let mut receiver =
		Hpke::<K, F, A>::setup_receiver_base(&kat_enc, &sk_r, &info).expect("setup_receiver_base");

	// The vectors list sequence numbers 0, 1, 2, ... in order.
	for (seq, e) in v.encryptions.iter().enumerate() {
		let aad = hex_decode(&e.aad);
		let pt = hex_decode(&e.pt);
		let ct = hex_decode(&e.ct);
		assert_eq!(
			sender.seal(&aad, &pt).expect("seal"),
			ct,
			"ct mismatch (seq {seq})"
		);
		assert_eq!(
			receiver.open(&aad, &ct).expect("open"),
			pt,
			"pt mismatch (seq {seq})"
		);
	}

	for e in &v.exports {
		let ctx = hex_decode(&e.exporter_context);
		let want = hex_decode(&e.exported_value);
		assert_eq!(
			sender.export(&ctx, e.L).expect("export"),
			want,
			"sender export"
		);
		assert_eq!(
			receiver.export(&ctx, e.L).expect("export"),
			want,
			"receiver export"
		);
	}
}

/// Every vendored row must be dispatched; a row that matches no arm fails the
/// test instead of being skipped.
#[test]
fn hpke_pq_draft_vectors() {
	let vectors: Vec<HpkePqVector> =
		serde_json::from_str(include_str!("test_vectors_hpke_pq.json")).expect("parse PQ KAT");
	assert_eq!(
		vectors.len(),
		4,
		"expected 4 vendored draft-ietf-hpke-pq rows"
	);

	let mut saw_mlkem1024_p384 = false;
	for v in &vectors {
		match (v.kem_id, v.kdf_id, v.aead_id) {
			// MLKEM1024-P384, HKDF-SHA384, AES-256-GCM (Appendix A.6).
			(0x0051, 0x0002, 0x0002) => {
				saw_mlkem1024_p384 = true;
				run_hpke_pq_vector::<MlKem1024P384, HkdfSha384, Aes256Gcm>(v);
				#[cfg(feature = "aws-lc")]
				run_hpke_pq_vector::<MlKem1024P384AwsLc, HkdfSha384, Aes256Gcm>(v);
			}
			// Controls: KEMs that already have an independent cross-check in
			// `tests/differential_rust_hpke.rs`. If these fail, the harness is
			// wrong rather than the KEM under test.
			(0x0041, 0x0001, 0x0001) => {
				run_hpke_pq_vector::<MlKem768, HkdfSha256, Aes128Gcm>(v);
			}
			(0x0042, 0x0002, 0x0002) => {
				run_hpke_pq_vector::<MlKem1024, HkdfSha384, Aes256Gcm>(v);
			}
			(0x647A, 0x0001, 0x0003) => {
				run_hpke_pq_vector::<XWingDraft06, HkdfSha256, ChaCha20Poly1305>(v);
			}
			(kem, kdf, aead) => {
				panic!("no runner for vendored row kem={kem:#06x} kdf={kdf:#06x} aead={aead:#06x}")
			}
		}
	}
	assert!(saw_mlkem1024_p384, "no MLKEM1024-P384 row was checked");
}

// ---------------------------------------------------------------------------
// draft-irtf-cfrg-concrete-hybrid-kems Appendix B.3: the MLKEM1024-P384 KEM.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct HybridVector {
	seed: String,
	randomness: String,
	encapsulation_key: String,
	decapsulation_key: String,
	/// ML-KEM-1024 `(d, z)` seed.
	decapsulation_key_pq: String,
	/// P-384 private scalar, big-endian.
	decapsulation_key_t: String,
	ciphertext: String,
	shared_secret: String,
}

#[test]
fn mlkem1024_p384_concrete_hybrid_vectors() {
	run_concrete_hybrid_vectors::<MlKem1024P384>();
}

/// The same vectors through the aws-lc-rs P-384 backend.
#[cfg(feature = "aws-lc")]
#[test]
fn mlkem1024_p384_aws_lc_concrete_hybrid_vectors() {
	run_concrete_hybrid_vectors::<MlKem1024P384AwsLc>();
}

fn run_concrete_hybrid_vectors<K: Kem>() {
	let vectors: Vec<HybridVector> =
		serde_json::from_str(include_str!("test_vectors_mlkem1024_p384.json"))
			.expect("parse MLKEM1024-P384 KAT");
	assert_eq!(vectors.len(), 10, "expected 10 MLKEM1024-P384 vectors");

	for (i, v) in vectors.iter().enumerate() {
		let ek = hex_decode(&v.encapsulation_key);
		let ss = hex_decode(&v.shared_secret);

		// GenerateKeyPair draws exactly the 32-byte seed.
		let seed = hex_decode(&v.seed);
		let mut rng = SeedRng(&seed);
		let (sk, pk) = K::generate(&mut rng).expect("generate from seed");
		rng.assert_drained("generate");
		assert_eq!(pk.as_ref(), ek.as_slice(), "ek mismatch (vector {i})");
		assert_eq!(
			K::sk_to_bytes(&sk).as_slice(),
			hex_decode(&v.decapsulation_key).as_slice(),
			"dk mismatch (vector {i})",
		);

		// The component keys from `expandDecapsKeyG`, checked against each
		// half of `ek` with this crate's own ML-KEM-1024 and P-384 code, so a
		// wrong seed split shows up here rather than only as an `ek` mismatch.
		let (ek_pq, ek_t) = ek.split_at(<MlKem1024 as Kem>::PUBLIC_KEY_LEN);
		// `MlKem1024::generate` draws exactly its 64-byte `(d, z)` seed.
		let dk_pq = hex_decode(&v.decapsulation_key_pq);
		let mut rng = SeedRng(&dk_pq);
		let (_, pq_pk) = MlKem1024::generate(&mut rng).expect("ML-KEM-1024 from dk_PQ");
		rng.assert_drained("ML-KEM-1024 generate");
		assert_eq!(pq_pk.as_ref(), ek_pq, "ek_PQ mismatch (vector {i})");
		let t_sk = P384::sk_from_bytes(&hex_decode(&v.decapsulation_key_t)).expect("dk_T bytes");
		assert_eq!(
			P384::pk_to_bytes(&P384::sk_to_pk(&t_sk)).as_slice(),
			ek_t,
			"ek_T mismatch (vector {i})",
		);

		// EncapsDerand: 32 bytes of ML-KEM randomness, then the 48-byte P-384
		// seed.
		let randomness = hex_decode(&v.randomness);
		let mut rng = SeedRng(&randomness);
		let (ss_enc, ct) = K::encap(&mut rng, &pk).expect("encap");
		rng.assert_drained("encap");
		assert_eq!(
			ct.as_ref(),
			hex_decode(&v.ciphertext).as_slice(),
			"ct mismatch (vector {i})",
		);
		assert_eq!(
			ss_enc.as_ref(),
			ss.as_slice(),
			"encap ss mismatch (vector {i})"
		);

		// Decapsulation of the vector's own ciphertext, with the generated
		// key, with one reloaded from its wire bytes, and to a public key
		// reloaded from its wire bytes.
		let ct = K::enc_from_bytes(&hex_decode(&v.ciphertext)).expect("ct bytes");
		assert_eq!(
			K::decap(&ct, &sk).expect("decap").as_ref(),
			ss.as_slice(),
			"decap ss mismatch (vector {i})",
		);
		let sk_loaded = K::sk_from_bytes(&hex_decode(&v.decapsulation_key)).expect("dk bytes");
		assert_eq!(
			K::decap(&ct, &sk_loaded).expect("decap").as_ref(),
			ss.as_slice(),
			"decap with reloaded dk mismatch (vector {i})",
		);
		let pk_loaded = K::pk_from_bytes(&ek).expect("ek bytes");
		let mut rng = SeedRng(&randomness);
		let (ss_enc2, ct2) = K::encap(&mut rng, &pk_loaded).expect("encap to reloaded ek");
		assert_eq!(ct2.as_ref(), ct.as_ref(), "ct to reloaded ek (vector {i})");
		assert_eq!(
			ss_enc2.as_ref(),
			ss.as_slice(),
			"ss to reloaded ek (vector {i})"
		);
	}
}
