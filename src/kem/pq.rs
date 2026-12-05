//! Post-quantum KEMs (X-Wing, ML-KEM-768, ML-KEM-1024, MLKEM1024-P384, and
//! the non-standard MLKEM768-P384).
//!
//! Available only with the `pq` feature. These KEMs intentionally do **not**
//! implement [`AuthKem`](crate::kem::AuthKem); HPKE Auth/AuthPsk modes are
//! defined only for DHKEMs.
//!
//! RFC 9180 predates all of them, so the HPKE registration of the standard
//! ones — KEM IDs, length parameters, and `DeriveKeyPair` — comes from
//! [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/)
//! (§3 for ML-KEM, §4 for the hybrids, where KEM ID `0x647A`
//! `MLKEM768-X25519` is X-Wing and `0x0051` is `MLKEM1024-P384`).
//! `DeriveKeyPair` there is built on the one-stage-KDF `LabeledDerive` of
//! [draft-ietf-hpke-hpke](https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/)
//! §4 rather than on RFC 9180's HKDF-based `LabeledExtract`/`LabeledExpand`.
//! MLKEM768-P384 has no registration: it reuses the MLKEM1024-P384
//! construction with ML-KEM-768 under a placeholder KEM ID.

use alloc::vec::Vec;

use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::HpkeError;
use crate::kem::dh::{DiffieHellman, P384, P384PrivateKeyWrap, P384PublicKeyWrap};
use crate::kem::{Kem, kem_suite_id};
use crate::sealed::Sealed;

/// `DeriveKeyPair` label — draft-ietf-hpke-pq §3.2 (ML-KEM) and §4.2 (hybrids).
const DERIVE_KEY_PAIR_LABEL: &[u8] = b"DeriveKeyPair";

/// `SHAKE256.LabeledDerive(ikm, label, context, L)` — the one-stage-KDF labeled
/// derivation of draft-ietf-hpke-hpke §4:
///
/// ```text
/// labeled_ikm = ikm || "HPKE-v1" || suite_id
///               || lengthPrefixed(label) || I2OSP(L, 2) || context
/// return SHAKE256(labeled_ikm, L)
/// ```
///
/// where `lengthPrefixed(x) = I2OSP(len(x), 2) || x`. `context` is empty at
/// every call site here, so it is not a parameter.
///
/// The field order deliberately differs from RFC 9180's `LabeledExpand`, which
/// leads with `I2OSP(L, 2)` and does not length-prefix the label. This is a
/// separate construction introduced for XOF-based KDFs; do not unify them.
fn shake256_labeled_derive(
	suite_id: [u8; 5],
	label: &[u8],
	ikm: &[u8],
	out: &mut [u8],
) -> Result<(), HpkeError> {
	use shake::digest::{ExtendableOutput, Update, XofReader};

	// Both lengths are compile-time constants at every call site (a 13-byte
	// label, a 32- or 64-byte output). Converting fallibly rather than with a
	// truncating cast keeps this free of unreachable panics.
	let label_len = u16::try_from(label.len()).map_err(|_| HpkeError::DeriveKeyPairError)?;
	let out_len = u16::try_from(out.len()).map_err(|_| HpkeError::DeriveKeyPairError)?;

	let mut h = shake::Shake256::default();
	h.update(ikm);
	h.update(b"HPKE-v1");
	h.update(&suite_id);
	h.update(&label_len.to_be_bytes());
	h.update(label);
	h.update(&out_len.to_be_bytes());
	h.finalize_xof().read(out);
	Ok(())
}

// ---------------------------------------------------------------------------
// X-Wing (draft-connolly-cfrg-xwing-kem-06), registered for HPKE as
// `MLKEM768-X25519`, KEM ID 0x647A (draft-ietf-hpke-pq §4).
// ---------------------------------------------------------------------------

/// X-Wing KEM (draft 06).
///
/// Hybrid X25519 + ML-KEM-768. Implements [`Kem`] only — no auth variant.
#[derive(Debug, Clone, Copy, Default)]
pub struct XWingDraft06;

impl Sealed for XWingDraft06 {}

/// Public (encapsulation) key for X-Wing.
///
/// Wire format: 1184 bytes ML-KEM-768 encapsulation key || 32 bytes X25519
/// public key. The structured `EncapsulationKey` is materialized once at
/// construction time so that repeated `encap` calls do not re-parse the
/// 1216-byte wire form.
#[derive(Clone, Debug)]
pub struct XWingPublicKey {
	bytes: Vec<u8>,
	parsed: x_wing::EncapsulationKey,
}

impl AsRef<[u8]> for XWingPublicKey {
	fn as_ref(&self) -> &[u8] {
		&self.bytes
	}
}

/// Private (decapsulation) key for X-Wing.
///
/// Stores the canonical 32-byte seed plus a cached
/// [`x_wing::DecapsulationKey`]. Caching the DK saves a SHAKE-256 expansion
/// and ML-KEM-768 keygen on every `decap` call (the construction-side
/// `expand_key` work). Wrapped in `Option` so `zeroize()` can drop the inner
/// DK and trigger its own zeroize-on-drop.
pub struct XWingPrivateKey {
	seed: [u8; 32],
	dk: Option<x_wing::DecapsulationKey>,
}

impl Zeroize for XWingPrivateKey {
	fn zeroize(&mut self) {
		self.seed.zeroize();
		// Dropping the cached DK triggers its zeroize-on-drop (the x_wing
		// crate scrubs the inner 32-byte sk under its `zeroize` feature).
		self.dk = None;
	}
}

impl ZeroizeOnDrop for XWingPrivateKey {}

impl Drop for XWingPrivateKey {
	fn drop(&mut self) {
		self.zeroize();
	}
}

/// Encapsulated key (ciphertext) for X-Wing.
///
/// Wire format: 1088 bytes ML-KEM-768 ciphertext || 32 bytes X25519 ciphertext.
#[derive(Clone, Debug)]
pub struct XWingEncappedKey(Vec<u8>);

impl AsRef<[u8]> for XWingEncappedKey {
	fn as_ref(&self) -> &[u8] {
		&self.0
	}
}

/// Shared secret produced by X-Wing encap/decap.
pub struct XWingSharedSecret([u8; 32]);

impl AsRef<[u8]> for XWingSharedSecret {
	fn as_ref(&self) -> &[u8] {
		&self.0
	}
}

impl Zeroize for XWingSharedSecret {
	fn zeroize(&mut self) {
		self.0.zeroize();
	}
}

impl ZeroizeOnDrop for XWingSharedSecret {}
impl Drop for XWingSharedSecret {
	fn drop(&mut self) {
		self.zeroize();
	}
}

impl Kem for XWingDraft06 {
	const ID: u16 = 0x647A;
	const ENCAPPED_KEY_LEN: usize = x_wing::CIPHERTEXT_SIZE;
	const PUBLIC_KEY_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
	const PRIVATE_KEY_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE;
	const SHARED_SECRET_LEN: usize = 32;

	type PublicKey = XWingPublicKey;
	type PrivateKey = XWingPrivateKey;
	type EncappedKey = XWingEncappedKey;
	type SharedSecret = XWingSharedSecret;

	fn generate<R: CryptoRng>(
		rng: &mut R,
	) -> Result<(Self::PrivateKey, Self::PublicKey), HpkeError> {
		let mut seed = Zeroizing::new([0u8; 32]);
		rng.fill_bytes(&mut seed[..]);
		Ok(keypair_from_seed(*seed))
	}

	fn derive_key_pair(ikm: &[u8]) -> Result<(Self::PrivateKey, Self::PublicKey), HpkeError> {
		// draft-ietf-hpke-pq §4.2, for KEM ID 0x647A (`MLKEM768-X25519`):
		//
		//   def DeriveKeyPair(ikm):
		//     seed = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)
		//     return KEM.DeriveKeyPair(seed)
		//
		// The draft says `ikm` SHOULD be at least 32 bytes. That is an entropy
		// obligation on the caller, which a length check cannot enforce, so any
		// length is accepted — as for the DHKEMs.
		let mut seed = Zeroizing::new([0u8; 32]);
		shake256_labeled_derive(
			kem_suite_id(Self::ID),
			DERIVE_KEY_PAIR_LABEL,
			ikm,
			&mut seed[..],
		)?;
		Ok(keypair_from_seed(*seed))
	}

	fn encap<R: CryptoRng>(
		rng: &mut R,
		pk_r: &Self::PublicKey,
	) -> Result<(Self::SharedSecret, Self::EncappedKey), HpkeError> {
		use x_wing::Encapsulate;
		// Use the cached parsed `EncapsulationKey` directly — no per-call
		// `try_from` over the 1216-byte wire form.
		let (ct, mut ss) = pk_r.parsed.encapsulate_with_rng(rng);
		let mut ss_bytes = [0u8; 32];
		ss_bytes.copy_from_slice(ss.as_ref());
		// Scrub the upstream shared-secret array; it is a plain `Array<u8, 32>`
		// with no zeroize-on-drop. The wrapper owns the only surviving copy.
		ss.zeroize();
		Ok((XWingSharedSecret(ss_bytes), XWingEncappedKey(ct.to_vec())))
	}

	fn decap(
		enc: &Self::EncappedKey,
		sk_r: &Self::PrivateKey,
	) -> Result<Self::SharedSecret, HpkeError> {
		use x_wing::Decapsulate;
		// Cached DK: skips the per-call `expand_key` that
		// `DecapsulationKey::from(seed)` performs at construction.
		// `dk` is populated by every constructor and only cleared by
		// `Zeroize::zeroize()`; reaching `decap` after a manual `zeroize`
		// is a use-after-zeroize at the call site, so reject explicitly
		// rather than panicking.
		let dk = sk_r.dk.as_ref().ok_or(HpkeError::DecapError)?;
		let mut ss = dk
			.decapsulate_slice(enc.0.as_slice())
			.map_err(|_| HpkeError::InvalidEncappedKey)?;
		let mut ss_bytes = [0u8; 32];
		ss_bytes.copy_from_slice(ss.as_ref());
		// Scrub the upstream shared-secret array (see `encap`).
		ss.zeroize();
		Ok(XWingSharedSecret(ss_bytes))
	}

	fn pk_from_bytes(b: &[u8]) -> Result<Self::PublicKey, HpkeError> {
		if b.len() != Self::PUBLIC_KEY_LEN {
			return Err(HpkeError::InvalidPublicKey);
		}
		let parsed =
			x_wing::EncapsulationKey::try_from(b).map_err(|_| HpkeError::InvalidPublicKey)?;
		Ok(XWingPublicKey {
			bytes: b.to_vec(),
			parsed,
		})
	}

	fn sk_from_bytes(b: &[u8]) -> Result<Self::PrivateKey, HpkeError> {
		if b.len() != Self::PRIVATE_KEY_LEN {
			return Err(HpkeError::InvalidPrivateKey);
		}
		let mut seed = Zeroizing::new([0u8; 32]);
		seed.copy_from_slice(b);
		let dk = x_wing::DecapsulationKey::from(*seed);
		Ok(XWingPrivateKey {
			seed: *seed,
			dk: Some(dk),
		})
	}

	fn enc_from_bytes(b: &[u8]) -> Result<Self::EncappedKey, HpkeError> {
		if b.len() != Self::ENCAPPED_KEY_LEN {
			return Err(HpkeError::InvalidEncappedKey);
		}
		Ok(XWingEncappedKey(b.to_vec()))
	}

	fn pk_to_bytes(pk: &Self::PublicKey) -> Vec<u8> {
		pk.bytes.clone()
	}

	fn sk_to_bytes(sk: &Self::PrivateKey) -> Zeroizing<Vec<u8>> {
		Zeroizing::new(sk.seed.to_vec())
	}
}

/// Derive an X-Wing keypair from a 32-byte seed, caching the parsed
/// decapsulation/encapsulation keys for fast subsequent use.
fn keypair_from_seed(seed: [u8; 32]) -> (XWingPrivateKey, XWingPublicKey) {
	use x_wing::{DecapsulationKey, Decapsulator, KeyExport};

	let dk = DecapsulationKey::from(seed);
	let ek = dk.encapsulation_key().clone();
	let pk_bytes = ek.to_bytes().to_vec();

	(
		XWingPrivateKey { seed, dk: Some(dk) },
		XWingPublicKey {
			bytes: pk_bytes,
			parsed: ek,
		},
	)
}

// ---------------------------------------------------------------------------
// ML-KEM-768 / ML-KEM-1024 (draft-ietf-hpke-pq §3; not in RFC 9180).
// Both parameter sets share a uniform FIPS 203 / ml-kem 0.3 API surface, so
// the wrappers + Kem impl + seed→keypair helper are emitted by `ml_kem_variant!`.
// `MlKemSharedSecret` is shared (same 32-byte output size for both variants).
// ---------------------------------------------------------------------------

/// Shared secret produced by ML-KEM encap/decap (32 bytes); same wire size for
/// ML-KEM-768, ML-KEM-1024 and the ML-KEM + P-384 hybrids.
pub struct MlKemSharedSecret([u8; 32]);

impl AsRef<[u8]> for MlKemSharedSecret {
	fn as_ref(&self) -> &[u8] {
		&self.0
	}
}

impl Zeroize for MlKemSharedSecret {
	fn zeroize(&mut self) {
		self.0.zeroize();
	}
}

impl ZeroizeOnDrop for MlKemSharedSecret {}
impl Drop for MlKemSharedSecret {
	fn drop(&mut self) {
		self.zeroize();
	}
}

/// Emit a [`Kem`] impl plus public/private/encapsulated-key wrappers and a
/// `from_seed` helper for an ML-KEM parameter set. Parameters: marker ident,
/// display name (used in doc strings), IANA KEM ID, `Nenc`, `Npk`, the
/// ml-kem `DecapsulationKey<P>` / `EncapsulationKey<P>` / `Ciphertext<P>`
/// concrete types, and the wrapper / helper names to emit.
macro_rules! ml_kem_variant {
	(
		$marker:ident, $variant:literal, $id:expr, $nenc:expr, $npk:expr,
		$dk:ty, $ek:ty, $ct:ty,
		$pk_wrap:ident, $sk_wrap:ident, $enc_wrap:ident, $from_seed:ident $(,)?
	) => {
		#[doc = concat!("`", $variant, "` (FIPS 203). Private keys are stored as the 64-byte (d, z) seed; the expanded decapsulation key is rebuilt from it.")]
		#[derive(Debug, Clone, Copy, Default)]
		pub struct $marker;

		impl Sealed for $marker {}

		#[doc = concat!("Public (encapsulation) key for `", $variant, "`. Parsed `EncapsulationKey` cached so `encap` skips the per-call decode of the wire bytes.")]
		#[derive(Clone, Debug)]
		pub struct $pk_wrap {
			bytes: Vec<u8>,
			parsed: $ek,
		}

		impl AsRef<[u8]> for $pk_wrap {
			fn as_ref(&self) -> &[u8] {
				&self.bytes
			}
		}

		#[doc = concat!("Private (decapsulation) key for `", $variant, "` — 64-byte `d || z` seed plus expanded `dk`. The `dk` is wrapped in `Option` so `zeroize()` can drop it and trigger its zeroize-on-drop, mirroring [`XWingPrivateKey`].")]
		pub struct $sk_wrap {
			dk: Option<$dk>,
			seed: [u8; 64],
		}

		impl Zeroize for $sk_wrap {
			fn zeroize(&mut self) {
				self.seed.zeroize();
				// Dropping the expanded `dk` triggers its zeroize-on-drop
				// (requires the `ml-kem/zeroize` feature, enabled in
				// Cargo.toml). Without this, a manual `zeroize()` would scrub
				// the seed but leave the fully expanded decapsulation key
				// usable in memory until drop.
				self.dk = None;
			}
		}

		impl ZeroizeOnDrop for $sk_wrap {}

		impl Drop for $sk_wrap {
			fn drop(&mut self) {
				self.zeroize();
			}
		}

		#[doc = concat!("Encapsulated key (ciphertext) for `", $variant, "`.")]
		#[derive(Clone, Debug)]
		pub struct $enc_wrap(Vec<u8>);

		impl AsRef<[u8]> for $enc_wrap {
			fn as_ref(&self) -> &[u8] {
				&self.0
			}
		}

		impl Kem for $marker {
			const ID: u16 = $id;
			const ENCAPPED_KEY_LEN: usize = $nenc;
			const PUBLIC_KEY_LEN: usize = $npk;
			const PRIVATE_KEY_LEN: usize = 64;
			const SHARED_SECRET_LEN: usize = 32;

			type PublicKey = $pk_wrap;
			type PrivateKey = $sk_wrap;
			type EncappedKey = $enc_wrap;
			type SharedSecret = MlKemSharedSecret;

			fn generate<R: CryptoRng>(
				rng: &mut R,
			) -> Result<(Self::PrivateKey, Self::PublicKey), HpkeError> {
				let mut seed = Zeroizing::new([0u8; 64]);
				rng.fill_bytes(&mut seed[..]);
				Ok($from_seed(*seed))
			}

			fn derive_key_pair(
				ikm: &[u8],
			) -> Result<(Self::PrivateKey, Self::PublicKey), HpkeError> {
				// draft-ietf-hpke-pq §3.2:
				//
				//   def DeriveKeyPair(ikm):
				//     dk = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 64)
				//     (_expanded_dk, ek) = expandDecapsKey(dk)
				//     return (dk, ek)
				//
				// `dk` is the 64-byte (d, z) seed handed to FIPS 203
				// KeyGen_internal. Parameter sets are separated twice over: by
				// `suite_id` here, and by KeyGen_internal mixing `k` (3 vs 4)
				// into G(d || k).
				let mut seed = Zeroizing::new([0u8; 64]);
				shake256_labeled_derive(
					kem_suite_id(Self::ID),
					DERIVE_KEY_PAIR_LABEL,
					ikm,
					&mut seed[..],
				)?;
				Ok($from_seed(*seed))
			}

			fn encap<R: CryptoRng>(
				rng: &mut R,
				pk_r: &Self::PublicKey,
			) -> Result<(Self::SharedSecret, Self::EncappedKey), HpkeError> {
				use ml_kem::kem::Encapsulate as _;
				// Cached parsed `EncapsulationKey` — no per-call `try_into`
				// + `<$ek>::new` over the 1184/1568-byte wire form.
				let (ct, mut ss) = pk_r.parsed.encapsulate_with_rng(rng);
				let mut ss_bytes = [0u8; 32];
				ss_bytes.copy_from_slice(ss.as_ref());
				// Scrub the upstream shared-secret array; `MlKemSharedSecret`
				// owns the only surviving copy.
				ss.zeroize();
				Ok((MlKemSharedSecret(ss_bytes), $enc_wrap(ct.to_vec())))
			}

			fn decap(
				enc: &Self::EncappedKey,
				sk_r: &Self::PrivateKey,
			) -> Result<Self::SharedSecret, HpkeError> {
				use ml_kem::kem::Decapsulate as _;
				// `dk` is populated by every constructor and only cleared by
				// `Zeroize::zeroize()`; reaching `decap` after a manual
				// `zeroize` is a use-after-zeroize at the call site, so
				// reject explicitly rather than panicking.
				let dk = sk_r.dk.as_ref().ok_or(HpkeError::DecapError)?;
				let ct: $ct = enc
					.0
					.as_slice()
					.try_into()
					.map_err(|_| HpkeError::InvalidEncappedKey)?;
				let mut ss = dk.decapsulate(&ct);
				let mut ss_bytes = [0u8; 32];
				ss_bytes.copy_from_slice(ss.as_ref());
				// Scrub the upstream shared-secret array (see `encap`).
				ss.zeroize();
				Ok(MlKemSharedSecret(ss_bytes))
			}

			fn pk_from_bytes(b: &[u8]) -> Result<Self::PublicKey, HpkeError> {
				if b.len() != Self::PUBLIC_KEY_LEN {
					return Err(HpkeError::InvalidPublicKey);
				}
				let ek_bytes: ml_kem::kem::Key<$ek> = b
					.try_into()
					.map_err(|_| HpkeError::InvalidPublicKey)?;
				let parsed =
					<$ek>::new(&ek_bytes).map_err(|_| HpkeError::InvalidPublicKey)?;
				Ok($pk_wrap {
					bytes: b.to_vec(),
					parsed,
				})
			}

			fn sk_from_bytes(b: &[u8]) -> Result<Self::PrivateKey, HpkeError> {
				if b.len() != Self::PRIVATE_KEY_LEN {
					return Err(HpkeError::InvalidPrivateKey);
				}
				let mut seed = Zeroizing::new([0u8; 64]);
				seed.copy_from_slice(b);
				let (sk, _pk) = $from_seed(*seed);
				Ok(sk)
			}

			fn enc_from_bytes(b: &[u8]) -> Result<Self::EncappedKey, HpkeError> {
				if b.len() != Self::ENCAPPED_KEY_LEN {
					return Err(HpkeError::InvalidEncappedKey);
				}
				Ok($enc_wrap(b.to_vec()))
			}

			fn pk_to_bytes(pk: &Self::PublicKey) -> Vec<u8> {
				pk.bytes.clone()
			}

			fn sk_to_bytes(sk: &Self::PrivateKey) -> Zeroizing<Vec<u8>> {
				Zeroizing::new(sk.seed.to_vec())
			}
		}

		fn $from_seed(seed: [u8; 64]) -> ($sk_wrap, $pk_wrap) {
			use ml_kem::kem::KeyExport as _;
			let ml_seed: ml_kem::Seed = seed.into();
			let dk = <$dk>::from_seed(ml_seed);
			let ek = dk.encapsulation_key().clone();
			let ek_bytes: Vec<u8> = ek.to_bytes().to_vec();
			(
				$sk_wrap { dk: Some(dk), seed },
				$pk_wrap {
					bytes: ek_bytes,
					parsed: ek,
				},
			)
		}
	};
}

ml_kem_variant!(
	MlKem768,
	"ML-KEM-768",
	0x0041,
	1088,
	1184,
	ml_kem::DecapsulationKey768,
	ml_kem::EncapsulationKey768,
	ml_kem::ml_kem_768::Ciphertext,
	MlKem768PublicKey,
	MlKem768PrivateKey,
	MlKem768EncappedKey,
	ml_kem_768_from_seed,
);

ml_kem_variant!(
	MlKem1024,
	"ML-KEM-1024",
	0x0042,
	1568,
	1568,
	ml_kem::DecapsulationKey1024,
	ml_kem::EncapsulationKey1024,
	ml_kem::ml_kem_1024::Ciphertext,
	MlKem1024PublicKey,
	MlKem1024PrivateKey,
	MlKem1024EncappedKey,
	ml_kem_1024_from_seed,
);

// ---------------------------------------------------------------------------
// ML-KEM + P-384 hybrids, built with the CG framework of
// draft-irtf-cfrg-hybrid-kems §5.5: an ML-KEM parameter set plus the P-384
// nominal group, with SHAKE256 as the PRG and SHA3-256 as the KDF.
//
// - `MlKem1024P384` is `MLKEM1024-P384` (draft-irtf-cfrg-concrete-hybrid-kems
//   §4.3), registered for HPKE as KEM ID 0x0051 (draft-ietf-hpke-pq §4).
// - `MlKem768P384` is the same construction with ML-KEM-768. No draft defines
//   it and its KEM ID is a private-use placeholder.
// - With the `aws-lc` feature, `MlKem1024P384AwsLc` and `MlKem768P384AwsLc`
//   are the same two KEMs, with the same IDs and wire bytes, whose P-384
//   operations run on aws-lc-rs instead of the RustCrypto `p384` crate.
//
// ML-KEM is always this crate's own `MlKem768` / `MlKem1024`. The P-384 half
// goes through the internal `P384Backend` trait. `ml_kem_p384_hybrid!` emits
// the per-KEM types and `Kem` impl; the seed expansion and the combiner are
// shared functions, so the official MLKEM1024-P384 vectors exercise the code
// path of every hybrid.
// ---------------------------------------------------------------------------

/// `Group_T.Nseed` for P-384 (draft-irtf-cfrg-concrete-hybrid-kems §3.1.1).
const P384_NSEED: usize = 48;

/// `Group_T.Nelem` for P-384: an uncompressed SEC1 point.
const P384_NELEM: usize = 97;

/// `Group_T.Nss` for P-384: the x-coordinate of the DH point.
const P384_NSS: usize = 48;

const _: () = assert!(P384_NELEM == P384::PUBLIC_KEY_LEN);

/// `KEM_PQ.Nseed` for ML-KEM: the `(d, z)` seed, for both parameter sets.
const ML_KEM_NSEED: usize = 64;

/// `Nseed` of an ML-KEM + P-384 hybrid, which is also its private-key length.
const ML_KEM_P384_NSEED: usize = 32;

/// HPKE KEM ID of `MlKem768P384`.
///
/// Placeholder in the private-use range: no registry entry or draft assigns
/// an ID to ML-KEM-768 + P-384. Change it here only.
const MLKEM768_P384_KEM_ID: u16 = 0xFF51;

/// The P-384 nominal-group operations that the hybrids need
/// (draft-irtf-cfrg-hybrid-kems §4.2), one impl per backend. Points cross
/// this boundary only as uncompressed 97-byte SEC1 encodings, so every
/// backend produces the same bytes on the wire.
trait P384Backend {
	/// A private scalar, held in the form that makes ECDH with it fast.
	/// `zeroize` scrubs the scalar: the `RustCrypto` backend replaces it with
	/// the scalar 1, and the aws-lc backend frees it, after which `dh` and
	/// `public_point*` return `None`.
	type Scalar: Zeroize;
	/// A validated public point, held in the form that makes ECDH with it
	/// fast.
	type Point: Clone + core::fmt::Debug;

	/// `RandomScalar(seed)` (draft-irtf-cfrg-concrete-hybrid-kems §3.1.1):
	/// `OS2IP(seed)`, or `None` if that is zero or not below the group order.
	/// P-384 has `Nseed = Nscalar = 48`, so the rejection loop has one
	/// candidate and `None` is the draft's "Rejection sampling failed"
	/// (probability below 2^-192 for a uniform seed).
	fn random_scalar(seed: &[u8; P384_NSEED]) -> Option<Self::Scalar>;

	/// `Exp(g, sk)` as a point and its encoding. `None` only on an internal
	/// backend failure.
	fn public_point(sk: &Self::Scalar) -> Option<(Self::Point, [u8; P384_NELEM])>;

	/// `Exp(g, sk)`, encoding only. Used for the ephemeral point in `encap`.
	fn public_point_bytes(sk: &Self::Scalar) -> Option<[u8; P384_NELEM]> {
		Self::public_point(sk).map(|(_, bytes)| bytes)
	}

	/// Parse an uncompressed SEC1 point and check that it is on the curve.
	/// Every other encoding is rejected.
	fn parse_point(bytes: &[u8]) -> Option<Self::Point>;

	/// `ElementToSharedSecret(Exp(pk, sk))`: the 48-byte x-coordinate.
	///
	/// The nominal-group definition has no check on the result, so an
	/// all-zero x-coordinate is a valid output here; only DHKEM rejects it
	/// (RFC 9180 §7.1.4). Every backend must agree on this.
	fn dh(sk: &Self::Scalar, pk: &Self::Point) -> Option<Zeroizing<[u8; P384_NSS]>>;
}

/// The `RustCrypto` `p384` crate, through this crate's `P384` DHKEM group.
struct RustCryptoP384;

impl P384Backend for RustCryptoP384 {
	type Scalar = P384PrivateKeyWrap;
	type Point = P384PublicKeyWrap;

	fn random_scalar(seed: &[u8; P384_NSEED]) -> Option<Self::Scalar> {
		// `P384::sk_from_bytes` applies exactly the `RandomScalar` check to a
		// 48-byte big-endian scalar.
		P384::sk_from_bytes(seed).ok()
	}

	fn public_point(sk: &Self::Scalar) -> Option<(Self::Point, [u8; P384_NELEM])> {
		let point = P384::sk_to_pk(sk);
		let bytes = point.as_ref().try_into().ok()?;
		Some((point, bytes))
	}

	fn parse_point(bytes: &[u8]) -> Option<Self::Point> {
		// Requires the uncompressed SEC1 form and a point on the curve.
		P384::pk_from_bytes(bytes).ok()
	}

	fn dh(sk: &Self::Scalar, pk: &Self::Point) -> Option<Zeroizing<[u8; P384_NSS]>> {
		// Not `P384::dh`: that is the DHKEM primitive, which rejects an
		// all-zero shared secret. `SharedSecret` zeroizes itself on drop.
		let shared = p384::ecdh::diffie_hellman(sk.0.to_nonzero_scalar(), pk.pk.as_affine());
		let mut out = Zeroizing::new([0u8; P384_NSS]);
		out.copy_from_slice(shared.raw_secret_bytes().get(..P384_NSS)?);
		Some(out)
	}
}

#[cfg(feature = "aws-lc")]
use aws_lc_p384::AwsLcP384;

#[cfg(feature = "aws-lc")]
mod aws_lc_p384 {
	use aws_lc_rs::agreement::{ECDH_P384, ParsedPublicKey, PrivateKey, UnparsedPublicKey, agree};
	use zeroize::{Zeroize, Zeroizing};

	use super::{P384_NELEM, P384_NSEED, P384_NSS, P384Backend};

	/// aws-lc-rs (AWS-LC) P-384.
	pub(super) struct AwsLcP384;

	/// An AWS-LC `EVP_PKEY` holding the scalar.
	///
	/// AWS-LC frees the key with `OPENSSL_free`, which cleanses the whole
	/// allocation first. `zeroize` drops the key to trigger that, so a later
	/// `dh` returns `None`.
	pub(super) struct AwsLcP384Scalar(Option<PrivateKey>);

	impl Zeroize for AwsLcP384Scalar {
		fn zeroize(&mut self) {
			self.0 = None;
		}
	}

	impl P384Backend for AwsLcP384 {
		type Scalar = AwsLcP384Scalar;
		type Point = ParsedPublicKey;

		fn random_scalar(seed: &[u8; P384_NSEED]) -> Option<Self::Scalar> {
			// `EC_KEY_set_private_key` rejects zero and values not below the
			// order, which is the `RandomScalar` check. The seed stays in the
			// caller's zeroizing buffer; AWS-LC's own copy is cleansed when
			// the key is freed.
			PrivateKey::from_private_key(&ECDH_P384, seed)
				.ok()
				.map(|sk| AwsLcP384Scalar(Some(sk)))
		}

		fn public_point(sk: &Self::Scalar) -> Option<(Self::Point, [u8; P384_NELEM])> {
			let bytes = Self::public_point_bytes(sk)?;
			let point = Self::parse_point(&bytes)?;
			Some((point, bytes))
		}

		fn public_point_bytes(sk: &Self::Scalar) -> Option<[u8; P384_NELEM]> {
			// The returned `PublicKey` holds a reference to the private
			// `EVP_PKEY`, so copy the encoding out and drop it here rather
			// than keep it in a public-key value.
			let public = sk.0.as_ref()?.compute_public_key().ok()?;
			public.as_ref().try_into().ok()
		}

		fn parse_point(bytes: &[u8]) -> Option<Self::Point> {
			// aws-lc-rs also accepts compressed, hybrid and SPKI encodings;
			// the hybrids allow only the uncompressed form.
			if bytes.len() != P384_NELEM || bytes.first() != Some(&0x04) {
				return None;
			}
			ParsedPublicKey::try_from(&UnparsedPublicKey::new(&ECDH_P384, bytes)).ok()
		}

		fn dh(sk: &Self::Scalar, pk: &Self::Point) -> Option<Zeroizing<[u8; P384_NSS]>> {
			// `agree` consumes the peer key; the clone only bumps the
			// `EVP_PKEY` reference count.
			agree(sk.0.as_ref()?, pk.clone(), (), |z| {
				let mut out = Zeroizing::new([0u8; P384_NSS]);
				out.copy_from_slice(z.get(..P384_NSS).ok_or(())?);
				Ok(out)
			})
			.ok()
		}
	}
}

/// The PRG step of `expandDecapsKeyG` (draft-irtf-cfrg-hybrid-kems §5.1.1):
///
/// ```text
/// seed_full = SHAKE256(seed, 64 + 48)
/// (seed_PQ, seed_T) = split(64, 48, seed_full)
/// ```
fn ml_kem_p384_expand_seed(
	seed: &[u8; ML_KEM_P384_NSEED],
) -> (Zeroizing<[u8; ML_KEM_NSEED]>, Zeroizing<[u8; P384_NSEED]>) {
	use shake::digest::{ExtendableOutput, Update, XofReader};

	let mut seed_pq = Zeroizing::new([0u8; ML_KEM_NSEED]);
	let mut seed_t = Zeroizing::new([0u8; P384_NSEED]);
	let mut xof = shake::Shake256::default();
	xof.update(seed);
	let mut reader = xof.finalize_xof();
	reader.read(&mut seed_pq[..]);
	reader.read(&mut seed_t[..]);
	(seed_pq, seed_t)
}

/// `C2PRICombiner` (draft-irtf-cfrg-hybrid-kems §5.1.3) with SHA3-256 as the
/// KDF (draft-irtf-cfrg-concrete-hybrid-kems §4.3):
///
/// ```text
/// ss_H = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)
/// ```
///
/// `ss_T` is the 48-byte x-coordinate of the DH point, `ct_T` the sender's
/// ephemeral point and `ek_T` the recipient's point, both 97-byte SEC1.
fn ml_kem_p384_combine(
	label: &[u8],
	ss_pq: &[u8],
	ss_t: &[u8],
	ct_t: &[u8],
	ek_t: &[u8],
) -> MlKemSharedSecret {
	use sha3::Digest;

	let mut h = sha3::Sha3_256::new();
	h.update(ss_pq);
	h.update(ss_t);
	h.update(ct_t);
	h.update(ek_t);
	h.update(label);
	// Finalize into the zeroizing wrapper itself, not into a temporary
	// digest array that would need a manual scrub.
	let mut ss = MlKemSharedSecret([0u8; 32]);
	h.finalize_into((&mut ss.0).into());
	ss
}

/// Emit an ML-KEM + P-384 hybrid: the marker type, its public, private and
/// encapsulated-key wrappers, its [`Kem`] impl and a `from_seed` helper.
/// Parameters: doc attributes for the marker, marker ident, display name,
/// HPKE KEM ID, combiner label, the [`P384Backend`], the ML-KEM marker and
/// its public-key, private-key and encapsulated-key wrappers and `from_seed`
/// helper (from `ml_kem_variant!`), and the wrapper / helper names to emit.
macro_rules! ml_kem_p384_hybrid {
	(
		$(#[$doc:meta])*
		$marker:ident, $display:literal, $id:expr, $label:expr, $backend:ty,
		$pq:ident, $pq_pk:ident, $pq_sk:ident, $pq_enc:ident, $pq_from_seed:ident,
		$pk_wrap:ident, $sk_wrap:ident, $enc_wrap:ident, $from_seed:ident $(,)?
	) => {
		$(#[$doc])*
		#[derive(Debug, Clone, Copy, Default)]
		pub struct $marker;

		impl Sealed for $marker {}

		#[doc = concat!(
			"Public (encapsulation) key for `", $display, "`.\n\n",
			"Wire format: the ML-KEM encapsulation key || the 97-byte uncompressed ",
			"SEC1 P-384 point. Both components are kept parsed, so `encap` does not ",
			"decode the ML-KEM key or validate the point again."
		)]
		#[derive(Clone, Debug)]
		pub struct $pk_wrap {
			bytes: Vec<u8>,
			pq: $pq_pk,
			t: <$backend as P384Backend>::Point,
		}

		impl AsRef<[u8]> for $pk_wrap {
			fn as_ref(&self) -> &[u8] {
				&self.bytes
			}
		}

		#[doc = concat!(
			"Private (decapsulation) key for `", $display, "`.\n\n",
			"Stores the canonical 32-byte seed plus both expanded component keys and ",
			"the serialized P-384 public point `ek_T`. The combiner needs `ek_T` on ",
			"every `decap`; caching it, as [`DhPrivateKey`](crate::kem::dh::DhPrivateKey) ",
			"does for the DHKEMs, saves a P-384 base-point multiplication per call. ",
			"Caching the component keys saves the SHAKE256 expansion and the ML-KEM ",
			"key generation."
		)]
		pub struct $sk_wrap {
			seed: [u8; ML_KEM_P384_NSEED],
			pq: $pq_sk,
			t: <$backend as P384Backend>::Scalar,
			ek_t: [u8; P384_NELEM],
		}

		impl Zeroize for $sk_wrap {
			fn zeroize(&mut self) {
				self.seed.zeroize();
				// The ML-KEM key drops its expanded `dk`, so a later `decap`
				// returns `DecapError`. The backend scrubs or drops the P-384
				// scalar.
				self.pq.zeroize();
				self.t.zeroize();
			}
		}

		impl ZeroizeOnDrop for $sk_wrap {}

		impl Drop for $sk_wrap {
			fn drop(&mut self) {
				self.zeroize();
			}
		}

		#[doc = concat!(
			"Encapsulated key (ciphertext) for `", $display, "`.\n\n",
			"Wire format: the ML-KEM ciphertext || the 97-byte uncompressed SEC1 ",
			"ephemeral P-384 point."
		)]
		#[derive(Clone, Debug)]
		pub struct $enc_wrap(Vec<u8>);

		impl AsRef<[u8]> for $enc_wrap {
			fn as_ref(&self) -> &[u8] {
				&self.0
			}
		}

		impl Kem for $marker {
			const ID: u16 = $id;
			const ENCAPPED_KEY_LEN: usize = <$pq as Kem>::ENCAPPED_KEY_LEN + P384_NELEM;
			const PUBLIC_KEY_LEN: usize = <$pq as Kem>::PUBLIC_KEY_LEN + P384_NELEM;
			const PRIVATE_KEY_LEN: usize = ML_KEM_P384_NSEED;
			const SHARED_SECRET_LEN: usize = 32;

			type PublicKey = $pk_wrap;
			type PrivateKey = $sk_wrap;
			type EncappedKey = $enc_wrap;
			type SharedSecret = MlKemSharedSecret;

			fn generate<R: CryptoRng>(
				rng: &mut R,
			) -> Result<(Self::PrivateKey, Self::PublicKey), HpkeError> {
				// draft-irtf-cfrg-hybrid-kems §5.2: DeriveKeyPair(random(Nseed)).
				let mut seed = Zeroizing::new([0u8; ML_KEM_P384_NSEED]);
				rng.fill_bytes(&mut seed[..]);
				$from_seed(*seed)
			}

			fn derive_key_pair(
				ikm: &[u8],
			) -> Result<(Self::PrivateKey, Self::PublicKey), HpkeError> {
				// draft-ietf-hpke-pq §4, as for X-Wing:
				//
				//   def DeriveKeyPair(ikm):
				//     seed = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)
				//     return KEM.DeriveKeyPair(seed)
				let mut seed = Zeroizing::new([0u8; ML_KEM_P384_NSEED]);
				shake256_labeled_derive(
					kem_suite_id(Self::ID),
					DERIVE_KEY_PAIR_LABEL,
					ikm,
					&mut seed[..],
				)?;
				$from_seed(*seed)
			}

			fn encap<R: CryptoRng>(
				rng: &mut R,
				pk_r: &Self::PublicKey,
			) -> Result<(Self::SharedSecret, Self::EncappedKey), HpkeError> {
				// draft-irtf-cfrg-hybrid-kems §5.5 `Encaps` with §5.1.1
				// `prepareEncapsG`. The ML-KEM randomness is drawn before the
				// P-384 seed. Appendix A fixes this order for `EncapsDerand`,
				// so the official vectors replay through this function with a
				// fixed RNG.
				let (ss_pq, ct_pq) = $pq::encap(rng, &pk_r.pq)?;
				let mut seed_e = Zeroizing::new([0u8; P384_NSEED]);
				rng.fill_bytes(&mut seed_e[..]);
				let sk_e = <$backend as P384Backend>::random_scalar(&seed_e)
					.ok_or(HpkeError::EncapError)?;
				let ct_t = <$backend as P384Backend>::public_point_bytes(&sk_e)
					.ok_or(HpkeError::EncapError)?;
				let ss_t = <$backend as P384Backend>::dh(&sk_e, &pk_r.t)
					.ok_or(HpkeError::EncapError)?;

				let ek_t = pk_r
					.bytes
					.get(<$pq as Kem>::PUBLIC_KEY_LEN..)
					.ok_or(HpkeError::InvalidPublicKey)?;
				let ss = ml_kem_p384_combine($label, ss_pq.as_ref(), &ss_t[..], &ct_t, ek_t);
				let mut enc = Vec::with_capacity(Self::ENCAPPED_KEY_LEN);
				enc.extend_from_slice(ct_pq.as_ref());
				enc.extend_from_slice(&ct_t);
				Ok((ss, $enc_wrap(enc)))
			}

			fn decap(
				enc: &Self::EncappedKey,
				sk_r: &Self::PrivateKey,
			) -> Result<Self::SharedSecret, HpkeError> {
				// draft-irtf-cfrg-hybrid-kems §5.5 `Decaps` with §5.1.1
				// `prepareDecapsG`. `expandDecapsKeyG` ran once, when `sk_r`
				// was built.
				let (ct_pq, ct_t) = enc
					.0
					.split_at_checked(<$pq as Kem>::ENCAPPED_KEY_LEN)
					.ok_or(HpkeError::InvalidEncappedKey)?;
				let pk_e = <$backend as P384Backend>::parse_point(ct_t)
					.ok_or(HpkeError::InvalidEncappedKey)?;
				// The ML-KEM `decap` returns `DecapError` for a zeroized `sk_r`.
				let ss_pq = $pq::decap(&$pq_enc(ct_pq.to_vec()), &sk_r.pq)?;
				let ss_t = <$backend as P384Backend>::dh(&sk_r.t, &pk_e)
					.ok_or(HpkeError::DecapError)?;
				Ok(ml_kem_p384_combine(
					$label,
					ss_pq.as_ref(),
					&ss_t[..],
					ct_t,
					&sk_r.ek_t,
				))
			}

			fn pk_from_bytes(b: &[u8]) -> Result<Self::PublicKey, HpkeError> {
				if b.len() != Self::PUBLIC_KEY_LEN {
					return Err(HpkeError::InvalidPublicKey);
				}
				let (ek_pq, ek_t) = b.split_at(<$pq as Kem>::PUBLIC_KEY_LEN);
				Ok($pk_wrap {
					pq: $pq::pk_from_bytes(ek_pq)?,
					t: <$backend as P384Backend>::parse_point(ek_t)
						.ok_or(HpkeError::InvalidPublicKey)?,
					bytes: b.to_vec(),
				})
			}

			fn sk_from_bytes(b: &[u8]) -> Result<Self::PrivateKey, HpkeError> {
				let seed: &[u8; ML_KEM_P384_NSEED] =
					b.try_into().map_err(|_| HpkeError::InvalidPrivateKey)?;
				let (sk, _pk) = $from_seed(*seed).map_err(|_| HpkeError::InvalidPrivateKey)?;
				Ok(sk)
			}

			fn enc_from_bytes(b: &[u8]) -> Result<Self::EncappedKey, HpkeError> {
				if b.len() != Self::ENCAPPED_KEY_LEN {
					return Err(HpkeError::InvalidEncappedKey);
				}
				Ok($enc_wrap(b.to_vec()))
			}

			fn pk_to_bytes(pk: &Self::PublicKey) -> Vec<u8> {
				pk.bytes.clone()
			}

			fn sk_to_bytes(sk: &Self::PrivateKey) -> Zeroizing<Vec<u8>> {
				Zeroizing::new(sk.seed.to_vec())
			}
		}

		/// `DeriveKeyPair(seed)` for the CG framework (draft-irtf-cfrg-hybrid-kems
		/// §5.5), with `expandDecapsKeyG` (§5.1.1) inlined:
		///
		/// ```text
		/// (seed_PQ, seed_T) = split(64, 48, SHAKE256(seed, 64 + 48))
		/// (dk_PQ, ek_PQ) = ML-KEM.DeriveKeyPair(seed_PQ)
		/// dk_T = P-384.RandomScalar(seed_T); ek_T = dk_T * G
		/// return (seed, ek_PQ || ek_T)
		/// ```
		fn $from_seed(seed: [u8; ML_KEM_P384_NSEED]) -> Result<($sk_wrap, $pk_wrap), HpkeError> {
			let (seed_pq, seed_t) = ml_kem_p384_expand_seed(&seed);
			let (pq_private, pq_public) = $pq_from_seed(*seed_pq);
			let t_private = <$backend as P384Backend>::random_scalar(&seed_t)
				.ok_or(HpkeError::DeriveKeyPairError)?;
			let (t_public, ek_t) = <$backend as P384Backend>::public_point(&t_private)
				.ok_or(HpkeError::DeriveKeyPairError)?;

			let mut bytes = Vec::with_capacity(<$marker as Kem>::PUBLIC_KEY_LEN);
			bytes.extend_from_slice(pq_public.as_ref());
			bytes.extend_from_slice(&ek_t);

			Ok((
				$sk_wrap {
					seed,
					pq: pq_private,
					t: t_private,
					ek_t,
				},
				$pk_wrap {
					bytes,
					pq: pq_public,
					t: t_public,
				},
			))
		}
	};
}

ml_kem_p384_hybrid!(
	/// `MLKEM1024-P384` hybrid KEM (draft-irtf-cfrg-concrete-hybrid-kems §4.3),
	/// HPKE KEM ID `0x0051` (draft-ietf-hpke-pq §4).
	///
	/// ML-KEM-1024 + P-384, combined with SHA3-256 over
	/// `ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384"`. The private key is
	/// a 32-byte seed. P-384 runs on the `RustCrypto` `p384` crate. Implements
	/// [`Kem`] only — no auth variant.
	MlKem1024P384,
	"MLKEM1024-P384",
	0x0051,
	b"MLKEM1024-P384",
	RustCryptoP384,
	MlKem1024,
	MlKem1024PublicKey,
	MlKem1024PrivateKey,
	MlKem1024EncappedKey,
	ml_kem_1024_from_seed,
	MlKem1024P384PublicKey,
	MlKem1024P384PrivateKey,
	MlKem1024P384EncappedKey,
	mlkem1024_p384_from_seed,
);

ml_kem_p384_hybrid!(
	/// `MLKEM768-P384` hybrid KEM. **Non-standard**: no IETF document defines
	/// it, and its HPKE KEM ID `0xFF51` is an unregistered placeholder that
	/// may change.
	///
	/// It is [`MlKem1024P384`] with ML-KEM-768 in place of ML-KEM-1024 and the
	/// combiner label `"MLKEM768-P384"`; everything else is identical. Wire
	/// sizes: `Npk = 1281` (1184 + 97), `Nenc = 1185` (1088 + 97), `Nsk = 32`,
	/// `Nsecret = 32`. P-384 runs on the `RustCrypto` `p384` crate. Implements
	/// [`Kem`] only — no auth variant.
	MlKem768P384,
	"MLKEM768-P384",
	MLKEM768_P384_KEM_ID,
	b"MLKEM768-P384",
	RustCryptoP384,
	MlKem768,
	MlKem768PublicKey,
	MlKem768PrivateKey,
	MlKem768EncappedKey,
	ml_kem_768_from_seed,
	MlKem768P384PublicKey,
	MlKem768P384PrivateKey,
	MlKem768P384EncappedKey,
	mlkem768_p384_from_seed,
);

#[cfg(feature = "aws-lc")]
ml_kem_p384_hybrid!(
	/// [`MlKem1024P384`] with its P-384 operations on aws-lc-rs (AWS-LC):
	/// the same KEM, KEM ID `0x0051` and wire bytes, interchangeable with
	/// [`MlKem1024P384`] key for key. ML-KEM still runs on the `RustCrypto`
	/// `ml-kem` crate. Requires the `aws-lc` feature.
	MlKem1024P384AwsLc,
	"MLKEM1024-P384",
	0x0051,
	b"MLKEM1024-P384",
	AwsLcP384,
	MlKem1024,
	MlKem1024PublicKey,
	MlKem1024PrivateKey,
	MlKem1024EncappedKey,
	ml_kem_1024_from_seed,
	MlKem1024P384AwsLcPublicKey,
	MlKem1024P384AwsLcPrivateKey,
	MlKem1024P384AwsLcEncappedKey,
	mlkem1024_p384_aws_lc_from_seed,
);

#[cfg(feature = "aws-lc")]
ml_kem_p384_hybrid!(
	/// [`MlKem768P384`] with its P-384 operations on aws-lc-rs (AWS-LC):
	/// the same non-standard KEM, placeholder KEM ID `0xFF51` and wire bytes,
	/// interchangeable with [`MlKem768P384`] key for key. ML-KEM still runs on
	/// the `RustCrypto` `ml-kem` crate. Requires the `aws-lc` feature.
	MlKem768P384AwsLc,
	"MLKEM768-P384",
	MLKEM768_P384_KEM_ID,
	b"MLKEM768-P384",
	AwsLcP384,
	MlKem768,
	MlKem768PublicKey,
	MlKem768PrivateKey,
	MlKem768EncappedKey,
	ml_kem_768_from_seed,
	MlKem768P384AwsLcPublicKey,
	MlKem768P384AwsLcPrivateKey,
	MlKem768P384AwsLcEncappedKey,
	mlkem768_p384_aws_lc_from_seed,
);

#[cfg(test)]
mod tests {
	use super::*;
	use rand::rngs::SysRng;
	use rand_core::UnwrapErr;

	// Roundtrip coverage lives in `tests/roundtrip.rs`. The tests here cover
	// behaviours that aren't expressible in the macro-generated matrix:
	// derive-key-pair input validation, parameter-set domain separation,
	// and seed-bytes round-tripping.

	/// `sk_to_bytes` ∘ `sk_from_bytes` roundtrips on every PQ KEM.
	macro_rules! sk_roundtrip_test {
		($name:ident, $kem:ty, $seed_len:expr) => {
			#[test]
			fn $name() {
				let mut os_rng = SysRng;
				let mut rng = UnwrapErr(&mut os_rng);
				let (sk_r, pk_r) = <$kem>::generate(&mut rng).unwrap();
				let sk_bytes = <$kem>::sk_to_bytes(&sk_r);
				assert_eq!(sk_bytes.len(), $seed_len);
				let sk_loaded = <$kem>::sk_from_bytes(&sk_bytes).unwrap();
				let (ss_e, enc) = <$kem>::encap(&mut rng, &pk_r).unwrap();
				let ss_d = <$kem>::decap(&enc, &sk_loaded).unwrap();
				assert_eq!(ss_e.as_ref(), ss_d.as_ref());
			}
		};
	}
	sk_roundtrip_test!(xwing_sk_to_bytes_roundtrip, XWingDraft06, 32);
	sk_roundtrip_test!(ml_kem_768_sk_to_bytes_roundtrip, MlKem768, 64);
	sk_roundtrip_test!(ml_kem_1024_sk_to_bytes_roundtrip, MlKem1024, 64);
	sk_roundtrip_test!(mlkem1024_p384_sk_to_bytes_roundtrip, MlKem1024P384, 32);
	sk_roundtrip_test!(mlkem768_p384_sk_to_bytes_roundtrip, MlKem768P384, 32);
	#[cfg(feature = "aws-lc")]
	sk_roundtrip_test!(
		mlkem1024_p384_aws_lc_sk_to_bytes_roundtrip,
		MlKem1024P384AwsLc,
		32
	);
	#[cfg(feature = "aws-lc")]
	sk_roundtrip_test!(
		mlkem768_p384_aws_lc_sk_to_bytes_roundtrip,
		MlKem768P384AwsLc,
		32
	);

	/// `DeriveKeyPair` derives a 32-byte seed via `LabeledDerive`
	/// (draft-ietf-hpke-pq §4.2), so any IKM length yields a working key pair.
	#[test]
	fn xwing_derive_key_pair_roundtrip() {
		let (sk_r, pk_r) = XWingDraft06::derive_key_pair(b"x-wing test ikm").unwrap();
		let mut os_rng = SysRng;
		let mut rng = UnwrapErr(&mut os_rng);
		let (ss_e, enc) = XWingDraft06::encap(&mut rng, &pk_r).unwrap();
		assert_eq!(
			XWingDraft06::decap(&enc, &sk_r).unwrap().as_ref(),
			ss_e.as_ref(),
		);
	}

	/// Even with the same 64-byte (d, z) seed, ML-KEM-768 and ML-KEM-1024
	/// produce different keys: FIPS 203 Algorithm 13 mixes the parameter `k`
	/// (3 vs 4) into G(d || k), so the two parameter sets are
	/// cryptographically independent for any shared seed.
	#[test]
	fn ml_kem_768_and_1024_derive_distinct_keys_from_same_ikm() {
		let ikm = [0x5Au8; 64];
		let (_, pk_768) = MlKem768::derive_key_pair(&ikm).unwrap();
		let (_, pk_1024) = MlKem1024::derive_key_pair(&ikm).unwrap();
		let n = pk_768.as_ref().len().min(pk_1024.as_ref().len());
		assert_ne!(&pk_768.as_ref()[..n], &pk_1024.as_ref()[..n]);
	}

	/// `derive_key_pair(ikm)` is deterministic, accepts any IKM length, and runs
	/// the IKM through `LabeledDerive` rather than using it verbatim as the
	/// (d, z) seed (draft-ietf-hpke-pq §3.2). The `assert_ne!` is the regression
	/// guard against reverting to the older draft-connolly convention, under
	/// which `ikm` *was* the seed and had to be exactly 64 bytes.
	macro_rules! ml_kem_derive_seed_test {
		($name:ident, $kem:ty) => {
			#[test]
			fn $name() {
				let ikm: [u8; 64] = core::array::from_fn(|i| u8::try_from(i).unwrap());
				let (sk1, pk1) = <$kem>::derive_key_pair(&ikm).unwrap();
				let (_, pk2) = <$kem>::derive_key_pair(&ikm).unwrap();
				assert_eq!(pk1.as_ref(), pk2.as_ref());
				assert_ne!(sk1.seed, ikm, "IKM must be run through LabeledDerive");

				// Every IKM length is accepted, and lengths are distinguished:
				// SHAKE absorbs the whole input, so padding is not truncation.
				let mut seen: Vec<Vec<u8>> = Vec::new();
				for len in [0usize, 1, 32, 63, 64, 65, 200] {
					let (_, pk) = <$kem>::derive_key_pair(&vec![0u8; len]).unwrap();
					let bytes = pk.as_ref().to_vec();
					assert!(!seen.contains(&bytes), "IKM length {len} collided");
					seen.push(bytes);
				}
			}
		};
	}
	ml_kem_derive_seed_test!(ml_kem_768_derive_key_pair_seed_invariants, MlKem768);
	ml_kem_derive_seed_test!(ml_kem_1024_derive_key_pair_seed_invariants, MlKem1024);

	/// A manual `zeroize()` must scrub the seed AND drop the cached expanded
	/// decapsulation key; a subsequent `decap` is a use-after-zeroize and
	/// must fail with `DecapError` rather than succeeding against expanded
	/// key material that survived the scrub.
	macro_rules! zeroize_disables_decap_test {
		($name:ident, $kem:ty) => {
			#[test]
			fn $name() {
				let mut os_rng = SysRng;
				let mut rng = UnwrapErr(&mut os_rng);
				let (mut sk_r, pk_r) = <$kem>::generate(&mut rng).unwrap();
				let (_, enc) = <$kem>::encap(&mut rng, &pk_r).unwrap();
				sk_r.zeroize();
				assert!(sk_r.seed.iter().all(|&b| b == 0));
				assert!(matches!(
					<$kem>::decap(&enc, &sk_r),
					Err(HpkeError::DecapError)
				));
			}
		};
	}
	zeroize_disables_decap_test!(xwing_zeroize_disables_decap, XWingDraft06);
	zeroize_disables_decap_test!(ml_kem_768_zeroize_disables_decap, MlKem768);
	zeroize_disables_decap_test!(ml_kem_1024_zeroize_disables_decap, MlKem1024);
	zeroize_disables_decap_test!(mlkem1024_p384_zeroize_disables_decap, MlKem1024P384);
	zeroize_disables_decap_test!(mlkem768_p384_zeroize_disables_decap, MlKem768P384);
	#[cfg(feature = "aws-lc")]
	zeroize_disables_decap_test!(
		mlkem1024_p384_aws_lc_zeroize_disables_decap,
		MlKem1024P384AwsLc
	);
	#[cfg(feature = "aws-lc")]
	zeroize_disables_decap_test!(
		mlkem768_p384_aws_lc_zeroize_disables_decap,
		MlKem768P384AwsLc
	);

	/// `derive_key_pair` is deterministic, accepts any IKM length, and is
	/// domain-separated by `suite_id` from the plain ML-KEM KEM whose key it
	/// expands into.
	macro_rules! ml_kem_p384_derive_test {
		($name:ident, $kem:ty, $pq:ty) => {
			#[test]
			fn $name() {
				let ikm = [0x5Au8; 64];
				let (_, pk1) = <$kem>::derive_key_pair(&ikm).unwrap();
				let (_, pk2) = <$kem>::derive_key_pair(&ikm).unwrap();
				assert_eq!(pk1.as_ref(), pk2.as_ref());

				let (_, pk_pq) = <$pq>::derive_key_pair(&ikm).unwrap();
				let nek = <$pq as Kem>::PUBLIC_KEY_LEN;
				assert_ne!(&pk1.as_ref()[..nek], pk_pq.as_ref());

				let mut seen: Vec<Vec<u8>> = Vec::new();
				for len in [0usize, 1, 31, 32, 33, 200] {
					let (_, pk) = <$kem>::derive_key_pair(&vec![0u8; len]).unwrap();
					let bytes = pk.as_ref().to_vec();
					assert!(!seen.contains(&bytes), "IKM length {len} collided");
					seen.push(bytes);
				}
			}
		};
	}
	ml_kem_p384_derive_test!(
		mlkem1024_p384_derive_key_pair_invariants,
		MlKem1024P384,
		MlKem1024
	);
	ml_kem_p384_derive_test!(
		mlkem768_p384_derive_key_pair_invariants,
		MlKem768P384,
		MlKem768
	);

	/// The two hybrids differ only in the ML-KEM parameter set, the KEM ID
	/// and the label, so the same IKM must still give unrelated keys.
	#[test]
	fn mlkem768_p384_and_mlkem1024_p384_derive_distinct_keys() {
		let ikm = [0x42u8; 64];
		let (_, pk_768) = MlKem768P384::derive_key_pair(&ikm).unwrap();
		let (_, pk_1024) = MlKem1024P384::derive_key_pair(&ikm).unwrap();
		let t = P384::PUBLIC_KEY_LEN;
		assert_ne!(
			&pk_768.as_ref()[pk_768.as_ref().len() - t..],
			&pk_1024.as_ref()[pk_1024.as_ref().len() - t..],
		);
	}

	/// `decap` reads `ek_T` from the private key instead of recomputing it.
	/// Every constructor must therefore cache the point that the public key
	/// carries.
	macro_rules! ml_kem_p384_cache_test {
		($name:ident, $kem:ty, $pq:ty, $backend:ty) => {
			#[test]
			fn $name() {
				let mut os_rng = SysRng;
				let mut rng = UnwrapErr(&mut os_rng);
				let (sk_gen, pk_gen) = <$kem>::generate(&mut rng).unwrap();
				let (sk_dkp, pk_dkp) = <$kem>::derive_key_pair(b"cache test").unwrap();
				let sk_loaded = <$kem>::sk_from_bytes(&<$kem>::sk_to_bytes(&sk_gen)).unwrap();
				let nek = <$pq as Kem>::PUBLIC_KEY_LEN;
				for (sk, pk) in [
					(&sk_gen, &pk_gen),
					(&sk_dkp, &pk_dkp),
					(&sk_loaded, &pk_gen),
				] {
					assert_eq!(sk.ek_t.as_slice(), &pk.as_ref()[nek..]);
					assert_eq!(
						<$backend as P384Backend>::public_point_bytes(&sk.t).unwrap(),
						sk.ek_t,
					);
				}
			}
		};
	}
	ml_kem_p384_cache_test!(
		mlkem1024_p384_private_key_caches_ek_t,
		MlKem1024P384,
		MlKem1024,
		RustCryptoP384
	);
	ml_kem_p384_cache_test!(
		mlkem768_p384_private_key_caches_ek_t,
		MlKem768P384,
		MlKem768,
		RustCryptoP384
	);
	#[cfg(feature = "aws-lc")]
	ml_kem_p384_cache_test!(
		mlkem1024_p384_aws_lc_private_key_caches_ek_t,
		MlKem1024P384AwsLc,
		MlKem1024,
		AwsLcP384
	);
	#[cfg(feature = "aws-lc")]
	ml_kem_p384_cache_test!(
		mlkem768_p384_aws_lc_private_key_caches_ek_t,
		MlKem768P384AwsLc,
		MlKem768,
		AwsLcP384
	);

	/// `RandomScalar` for P-384 accepts exactly the scalars in `[1, n)`
	/// (draft-irtf-cfrg-concrete-hybrid-kems §3.1.1), on every backend.
	/// Parsing a point accepts only the uncompressed SEC1 form.
	macro_rules! p384_backend_test {
		($name:ident, $backend:ty) => {
			#[test]
			fn $name() {
				type B = $backend;
				let order: [u8; P384_NSEED] = hex::decode(
					"ffffffffffffffffffffffffffffffffffffffffffffffff\
					 c7634d81f4372ddf581a0db248b0a77aecec196accc52973",
				)
				.unwrap()
				.try_into()
				.unwrap();
				let mut below = order;
				below[P384_NSEED - 1] -= 1;
				let mut one = [0u8; P384_NSEED];
				one[P384_NSEED - 1] = 1;

				assert!(B::random_scalar(&[0u8; P384_NSEED]).is_none());
				assert!(B::random_scalar(&order).is_none());
				assert!(B::random_scalar(&[0xFFu8; P384_NSEED]).is_none());
				assert!(B::random_scalar(&below).is_some());
				let sk = B::random_scalar(&one).unwrap();

				// Scalar 1 gives the generator, whose x-coordinate starts
				// 0xaa87ca22 (SP 800-186 §3.2.1.4).
				let (point, bytes) = B::public_point(&sk).unwrap();
				assert_eq!(bytes[..5], [0x04, 0xaa, 0x87, 0xca, 0x22]);
				assert_eq!(B::dh(&sk, &point).unwrap()[..], bytes[1..49]);

				// Compressed, hybrid and off-curve encodings are rejected.
				assert!(B::parse_point(&bytes).is_some());
				let mut compressed = bytes[..49].to_vec();
				compressed[0] = 0x02 | (bytes[96] & 1);
				assert!(B::parse_point(&compressed).is_none());
				let mut hybrid = bytes;
				hybrid[0] = 0x06 | (bytes[96] & 1);
				assert!(B::parse_point(&hybrid).is_none());
				let mut off_curve = bytes;
				off_curve[96] ^= 1;
				assert!(B::parse_point(&off_curve).is_none());

				// `zeroize` scrubs the scalar: it no longer gives its point.
				let mut sk = B::random_scalar(&below).unwrap();
				let before = B::public_point_bytes(&sk).unwrap();
				sk.zeroize();
				assert_ne!(B::public_point_bytes(&sk), Some(before));

				// An all-zero x-coordinate is a valid `ElementToSharedSecret`
				// output. `ZERO_X_POINT` is d^-1 * (0, sqrt(b)) for the P-384
				// scalar d of the hybrid seed [0x01; 32].
				let (_, seed_t) = ml_kem_p384_expand_seed(&[0x01; 32]);
				let d = B::random_scalar(&seed_t).unwrap();
				let point = B::parse_point(&hex::decode(ZERO_X_POINT).unwrap()).unwrap();
				assert_eq!(*B::dh(&d, &point).unwrap(), [0u8; P384_NSS]);
			}
		};
	}
	p384_backend_test!(p384_backend_rust_crypto, RustCryptoP384);
	#[cfg(feature = "aws-lc")]
	p384_backend_test!(p384_backend_aws_lc, AwsLcP384);

	/// A P-384 point whose product with the scalar of the hybrid seed
	/// [0x01; 32] has x-coordinate zero.
	const ZERO_X_POINT: &str = "04f3cfc5daff161db218441fa75575812a50eac9852ba6349c3c45a52ebcfc8486\
		d538b05ac926fe795f956310e5a0eac7cf1959f4f4b328393cc533a95ea23e4938d438d43aa943ab10bc3cb5fc\
		e858c5063740d507f8d217fdd5fb36743c7037";

	/// DHKEM(P-384) still rejects the all-zero shared secret
	/// (RFC 9180 §7.1.4) that the hybrids accept.
	#[test]
	fn p384_dhkem_still_rejects_zero_x() {
		let (_, seed_t) = ml_kem_p384_expand_seed(&[0x01; 32]);
		let d = P384::sk_from_bytes(&seed_t[..]).unwrap();
		let point = P384::pk_from_bytes(&hex::decode(ZERO_X_POINT).unwrap()).unwrap();
		assert!(matches!(P384::dh(&d, &point), Err(HpkeError::EncapError)));
	}

	/// After `zeroize`, the aws-lc scalar is freed and every operation with
	/// it fails. This is checked at the backend level because
	/// `zeroize_disables_decap_test` already fails on the ML-KEM half.
	#[cfg(feature = "aws-lc")]
	#[test]
	fn p384_backend_aws_lc_zeroize_disables_dh() {
		let mut sk = AwsLcP384::random_scalar(&[0x11; P384_NSEED]).unwrap();
		let (point, _) = AwsLcP384::public_point(&sk).unwrap();
		assert!(AwsLcP384::dh(&sk, &point).is_some());
		sk.zeroize();
		assert!(AwsLcP384::dh(&sk, &point).is_none());
		assert!(AwsLcP384::public_point_bytes(&sk).is_none());
	}
}
