//! Post-quantum known-answer tests against the official draft vectors.
//!
//! Sources:
//! - `tests/test_vectors_xwing.json`: `spec/test-vectors.json` from
//!   <https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem>, as vendored
//!   by the `x-wing` crate's own KAT suite.
//! - `tests/test_vectors_hpke_pq.json`: the rows of `test-vectors.json` from
//!   <https://github.com/hpkewg/hpke-pq> (tag `draft-ietf-hpke-pq-05`) whose
//!   ciphersuites this crate implements.
//! - `tests/test_vectors_mlkem1024_p384.json`: the `mlkem1024_p384` vectors of
//!   `test-vectors.json` from
//!   <https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems> (commit
//!   `e76e193`).
//!
//! These KEMs postdate RFC 9180, so `tests/test_vectors.json` covers none of
//! them. The vectors pin the parts that a self-consistency roundtrip cannot
//! check: seed to key-pair expansion, the wire formats, and the shared secret.
//! `generate` and `encap` are driven from the vectors' seeds through the public
//! `Kem` API, so this needs no `hazmat-` feature. The last two files are
//! excluded from the published crate, so their tests run from a git checkout.

#![cfg(feature = "pq")]
#![allow(non_snake_case)]

use core::convert::Infallible;
use std::fs::File;
use std::io::BufReader;

use hpke_ng::*;
use rand_core::{TryCryptoRng, TryRng};
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct XWingVector {
	/// Key-generation seed; also the canonical private key.
	seed: String,
	/// Encapsulation randomness (64 bytes).
	eseed: String,
	/// Expected shared secret.
	ss: String,
	/// Expected serialized private key.
	sk: String,
	/// Expected serialized public key.
	pk: String,
	/// Expected ciphertext (encapsulated key).
	ct: String,
}

fn hex_decode(s: &str) -> Vec<u8> {
	hex::decode(s).expect("invalid hex in vector")
}

fn load<T: DeserializeOwned>(path: &str) -> T {
	let f = File::open(path).expect(path);
	serde_json::from_reader(BufReader::new(f)).expect(path)
}

/// Replays a fixed byte string as randomness, so `generate` and `encap` become
/// deterministic and directly comparable against the vectors. Panics if a
/// caller draws more bytes than the vector supplies — that would mean the
/// randomness budget changed and the vector no longer applies.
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
fn xwing_draft_vectors() {
	let vectors: Vec<XWingVector> =
		serde_json::from_str(include_str!("test_vectors_xwing.json")).expect("parse X-Wing KAT");
	assert_eq!(vectors.len(), 3, "expected 3 X-Wing draft vectors");

	for (i, v) in vectors.iter().enumerate() {
		// Seed -> key pair, and both serializations.
		let seed = hex_decode(&v.seed);
		let (sk, pk) = XWingDraft06::generate(&mut SeedRng(&seed)).expect("generate from seed");
		assert_eq!(
			XWingDraft06::sk_to_bytes(&sk).as_slice(),
			hex_decode(&v.sk).as_slice(),
			"sk mismatch (vector {i})",
		);
		assert_eq!(
			pk.as_ref(),
			hex_decode(&v.pk).as_slice(),
			"pk mismatch (vector {i})",
		);

		// Encapsulation is deterministic given the vector's ephemeral seed.
		let eseed = hex_decode(&v.eseed);
		let (ss_enc, enc) = XWingDraft06::encap(&mut SeedRng(&eseed), &pk).expect("encap");
		assert_eq!(
			enc.as_ref(),
			hex_decode(&v.ct).as_slice(),
			"ct mismatch (vector {i})",
		);
		assert_eq!(
			ss_enc.as_ref(),
			hex_decode(&v.ss).as_slice(),
			"encap shared secret mismatch (vector {i})",
		);

		// Decapsulation of the vector's own ciphertext, with the generated key
		// and with one reloaded from its wire bytes.
		let ct = XWingDraft06::enc_from_bytes(&hex_decode(&v.ct)).expect("enc bytes");
		assert_eq!(
			XWingDraft06::decap(&ct, &sk).expect("decap").as_ref(),
			hex_decode(&v.ss).as_slice(),
			"decap shared secret mismatch (vector {i})",
		);

		let sk_loaded = XWingDraft06::sk_from_bytes(&hex_decode(&v.sk)).expect("sk bytes");
		assert_eq!(
			XWingDraft06::decap(&ct, &sk_loaded)
				.expect("decap")
				.as_ref(),
			hex_decode(&v.ss).as_slice(),
			"decap with reloaded sk mismatch (vector {i})",
		);
	}
}

// ---------------------------------------------------------------------------
// draft-ietf-hpke-pq-05 Appendix A: full HPKE, Base mode.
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

/// The sender reproduces `enc`, every ciphertext and every export from
/// `ikmE`; the receiver opens the vector's own ciphertexts.
fn run_hpke_pq_vector<K: Kem, F: Kdf, A: SealingAead>(v: &HpkePqVector) {
	assert_eq!(v.mode, 0);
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

	let ikm_e = hex_decode(&v.ikmE);
	let mut rng = SeedRng(&ikm_e);
	let (ss, enc) = K::encap(&mut rng, &pk_r).expect("encap");
	assert!(rng.0.is_empty(), "encap left randomness unused");
	assert_eq!(enc.as_ref(), hex_decode(&v.enc).as_slice(), "enc mismatch");
	assert_eq!(
		ss.as_ref(),
		hex_decode(&v.shared_secret).as_slice(),
		"shared_secret mismatch",
	);
	assert_eq!(
		K::decap(&enc, &sk_r).expect("decap").as_ref(),
		ss.as_ref(),
		"decap mismatch",
	);

	let (_, mut sender) = Hpke::<K, F, A>::setup_sender_base(&mut SeedRng(&ikm_e), &pk_r, &info)
		.expect("setup_sender_base");
	let mut receiver =
		Hpke::<K, F, A>::setup_receiver_base(&enc, &sk_r, &info).expect("setup_receiver_base");
	for (seq, e) in v.encryptions.iter().enumerate() {
		let (aad, pt, ct) = (hex_decode(&e.aad), hex_decode(&e.pt), hex_decode(&e.ct));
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

macro_rules! kat_hpke_pq {
	($name:ident, $kem:ty, $kdf:ty, $aead:ty) => {
		#[test]
		fn $name() {
			let vectors: Vec<HpkePqVector> = load("tests/test_vectors_hpke_pq.json");
			let mut count = 0usize;
			for v in vectors.iter().filter(|v| {
				v.kem_id == <$kem>::ID && v.kdf_id == <$kdf>::ID && v.aead_id == <$aead>::ID
			}) {
				count += 1;
				run_hpke_pq_vector::<$kem, $kdf, $aead>(v);
			}
			assert!(count > 0, "no vectors for {}", stringify!($name));
		}
	};
}

kat_hpke_pq!(kat_mlkem768_sha256_aes128, MlKem768, HkdfSha256, Aes128Gcm);
kat_hpke_pq!(
	kat_mlkem1024_sha384_aes256,
	MlKem1024,
	HkdfSha384,
	Aes256Gcm
);
kat_hpke_pq!(
	kat_xwing_sha256_chacha20,
	XWingDraft06,
	HkdfSha256,
	ChaCha20Poly1305
);
kat_hpke_pq!(
	kat_mlkem1024p384_sha384_aes256,
	MlKem1024P384,
	HkdfSha384,
	Aes256Gcm
);
#[cfg(feature = "aws-lc")]
kat_hpke_pq!(
	kat_mlkem1024p384_aws_lc_sha384_aes256,
	MlKem1024P384AwsLc,
	HkdfSha384,
	Aes256Gcm
);

// ---------------------------------------------------------------------------
// draft-irtf-cfrg-concrete-hybrid-kems-04 Appendix B.3: the MLKEM1024-P384 KEM.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct MlKem1024P384Vector {
	seed: String,
	randomness: String,
	encapsulation_key: String,
	decapsulation_key: String,
	ciphertext: String,
	shared_secret: String,
}

#[test]
fn mlkem1024_p384_draft_vectors() {
	run_mlkem1024_p384_draft_vectors::<MlKem1024P384>();
}

#[cfg(feature = "aws-lc")]
#[test]
fn mlkem1024_p384_aws_lc_draft_vectors() {
	run_mlkem1024_p384_draft_vectors::<MlKem1024P384AwsLc>();
}

fn run_mlkem1024_p384_draft_vectors<K: Kem>() {
	let vectors: Vec<MlKem1024P384Vector> = load("tests/test_vectors_mlkem1024_p384.json");
	assert!(!vectors.is_empty());

	for (i, v) in vectors.iter().enumerate() {
		let seed = hex_decode(&v.seed);
		let mut rng = SeedRng(&seed);
		let (sk, pk) = K::generate(&mut rng).expect("generate from seed");
		assert!(rng.0.is_empty(), "generate left randomness unused");
		assert_eq!(
			K::sk_to_bytes(&sk).as_slice(),
			hex_decode(&v.decapsulation_key).as_slice(),
			"dk mismatch (vector {i})",
		);
		assert_eq!(
			pk.as_ref(),
			hex_decode(&v.encapsulation_key).as_slice(),
			"ek mismatch (vector {i})",
		);

		let randomness = hex_decode(&v.randomness);
		let mut rng = SeedRng(&randomness);
		let (ss, ct) = K::encap(&mut rng, &pk).expect("encap");
		assert!(rng.0.is_empty(), "encap left randomness unused");
		assert_eq!(
			ct.as_ref(),
			hex_decode(&v.ciphertext).as_slice(),
			"ct mismatch (vector {i})",
		);
		assert_eq!(
			ss.as_ref(),
			hex_decode(&v.shared_secret).as_slice(),
			"encap shared secret mismatch (vector {i})",
		);

		let ct = K::enc_from_bytes(&hex_decode(&v.ciphertext)).expect("ct bytes");
		let sk_loaded = K::sk_from_bytes(&hex_decode(&v.decapsulation_key)).expect("dk bytes");
		assert_eq!(
			K::decap(&ct, &sk_loaded).expect("decap").as_ref(),
			hex_decode(&v.shared_secret).as_slice(),
			"decap shared secret mismatch (vector {i})",
		);
	}
}
