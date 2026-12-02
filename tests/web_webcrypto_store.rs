//! The browser key store: `WebCrypto` keys that never leave the browser, kept across a
//! reload in `IndexedDB`, used by generation to seal, open, authenticate and sign.
//!
//! Red by design until `web::WebCryptoStore` exists (the store and the operation trait
//! it implements are not built yet): this file pins the contract first.
//!
//! Runs only in a browser (`wasm-pack test --headless --chrome --firefox -- --features web`);
//! the count of passed tests is checked by `scripts/web_test_count.py`, which fails on 0.
//!
//! Oracles (each against something outside the store):
//! 1. non-extractable: `extractable` is false and `exportKey` rejects, also for the key
//!    read back from `IndexedDB`;
//! 2. sealing: the independent `aes-gcm` crate opens what the store sealed under a known key,
//!    and the store opens what `aes-gcm` sealed; the MAC equals HMAC-SHA-256 computed by the
//!    `hmac` crate over the framed context and message;
//! 3. signing: RFC 8032 §7.1 test 1 (an empty message) gives the published signature,
//!    `ed25519-dalek` and `alice-sign` verify the store's signature on another message, and
//!    the store verifies `alice-sign`'s signature made from the same seed;
//! 4. tampering with the tag, the associated data or the generation makes `open` fail;
//! 5. generations: after a rotation the current generation is the new one and the old one
//!    still opens; generation 0 and an unknown one are `UnknownGeneration`, a removed one is
//!    `Irrecoverable`;
//! 6. a generation that reached its seal limit is not used for sealing any more;
//! 7. persistence: after closing the database and dropping every handle, a fresh `open`
//!    of the same database opens what was sealed before (the reload itself is
//!    `tests/web/reload.spec.mjs`);
//! 8. no `IndexedDB`, or a refused persistence request, is `Unavailable`, not a panic.
//! 9. `import_known` over an existing or removed generation is refused, and the old value opens;
//! 10. two connections (tabs) rotating at once get different generations, each key usable from both;
//! 11. concurrent seals from two connections stop exactly at the seal limit.

#![cfg(all(target_arch = "wasm32", feature = "web"))]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use alice_os_keystore::web::{KeyUse, KnownKeys, WebCryptoStore};
use alice_os_keystore::{AsyncKeyOps, KeyGeneration, KeyOpsError, KeyProviderError};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

/// A database name of its own for each test, so the tests do not see each other's keys.
fn db(name: &str) -> String {
    format!("alice-os-keystore-test-{name}")
}

/// Seal under the current generation, as a consumer does: ask for it, then seal under it.
async fn seal_now(
    store: &WebCryptoStore,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(KeyGeneration, Vec<u8>), KeyOpsError> {
    let g = store.current_generation().await?;
    Ok((g, store.seal(g, aad, plaintext).await?))
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The AMS2 layout as the design fixes it: magic, generation (u32 BE), 96-bit nonce, then
/// the AES-256-GCM ciphertext with its 16-byte tag.
fn split_sealed(sealed: &[u8]) -> (u32, [u8; 12], &[u8]) {
    assert_eq!(
        &sealed[..4],
        b"AMS2",
        "the sealed value starts with the AMS2 magic"
    );
    let generation = u32::from_be_bytes(sealed[4..8].try_into().expect("4 bytes"));
    let nonce: [u8; 12] = sealed[8..20].try_into().expect("12 bytes");
    (generation, nonce, &sealed[20..])
}

// RFC 8032 §7.1, test 1
const RFC8032_SECRET: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const RFC8032_SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

/// Oracle 1: no key of the store can be exported, before or after `IndexedDB`.
#[wasm_bindgen_test]
async fn the_keys_cannot_be_exported_before_or_after_indexeddb() {
    let store = WebCryptoStore::open(&db("export")).await.expect("open");
    let g = store.rotate().await.expect("rotate");
    for kind in [KeyUse::Seal, KeyUse::Mac, KeyUse::Sign] {
        let key = store.crypto_key(g, kind).await.expect("key");
        assert!(!key.extractable(), "{kind:?} is extractable");
        let subtle = web_sys::window()
            .expect("window")
            .crypto()
            .expect("crypto")
            .subtle();
        for format in ["raw", "jwk", "pkcs8"] {
            let refused = JsFuture::from(subtle.export_key(format, &key).expect("promise")).await;
            let err = refused.expect_err("exportKey must reject");
            let name = err
                .dyn_ref::<web_sys::DomException>()
                .map(web_sys::DomException::name);
            assert!(
                matches!(
                    name.as_deref(),
                    Some("InvalidAccessError" | "NotSupportedError")
                ),
                "{kind:?} {format}: {name:?}"
            );
        }
    }
    store.close();
    let reopened = WebCryptoStore::open(&db("export")).await.expect("reopen");
    for kind in [KeyUse::Seal, KeyUse::Mac, KeyUse::Sign] {
        let key = reopened.crypto_key(g, kind).await.expect("key read back");
        assert!(
            !key.extractable(),
            "{kind:?} became extractable in IndexedDB"
        );
    }
    reopened.delete_database().await.expect("cleanup");
}

/// Oracle 2: the store and the independent `aes-gcm` crate open each other's values.
#[wasm_bindgen_test]
async fn the_store_and_an_independent_aes_gcm_open_each_others_values() {
    let key = [0x42u8; 32];
    let store = WebCryptoStore::import_known(
        &db("aes"),
        KnownKeys {
            generation: 1,
            seal: key,
            mac: [0x24; 32],
            sign_pkcs8: None,
        },
    )
    .await
    .expect("import");
    let aad = b"the associated data";
    let message = b"a value the store seals";
    let (g, sealed) = seal_now(&store, aad, message).await.expect("seal");
    let (stored_g, nonce, body) = split_sealed(&sealed);
    assert_eq!((g, stored_g), (1, 1));
    let reference = Aes256Gcm::new_from_slice(&key).expect("key");
    let opened = reference
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: body, aad })
        .expect("aes-gcm opens the store's value");
    assert_eq!(opened, message);

    let theirs = reference
        .encrypt(
            Nonce::from_slice(&[7u8; 12]),
            Payload {
                msg: b"sealed elsewhere",
                aad,
            },
        )
        .expect("encrypt");
    let mut framed = b"AMS2".to_vec();
    framed.extend(1u32.to_be_bytes());
    framed.extend([7u8; 12]);
    framed.extend(&theirs);
    assert_eq!(
        store.open(1, aad, &framed).await.expect("open"),
        b"sealed elsewhere"
    );
    store.delete_database().await.expect("cleanup");
}

/// Oracle 2b: the MAC is HMAC-SHA-256 over `len(context) (u64 LE) || context || message`,
/// computed independently with the `hmac` and `sha2` crates, so that moving bytes between the
/// context and the message changes the tag.
#[wasm_bindgen_test]
async fn the_mac_is_hmac_sha256_over_the_framed_context_and_message() {
    use hmac::{Hmac, KeyInit, Mac};
    let mac_key = [0x5au8; 32];
    let store = WebCryptoStore::import_known(
        &db("mac"),
        KnownKeys {
            generation: 1,
            seal: [0x11; 32],
            mac: mac_key,
            sign_pkcs8: None,
        },
    )
    .await
    .expect("import");
    let reference = |context: &[u8], message: &[u8]| -> [u8; 32] {
        let mut h = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&mac_key).expect("key");
        h.update(&(context.len() as u64).to_le_bytes());
        h.update(context);
        h.update(message);
        h.finalize().into_bytes().into()
    };
    let ab_c = store.mac(1, b"ab", b"c").await.expect("mac");
    let a_bc = store.mac(1, b"a", b"bc").await.expect("mac");
    assert_eq!(ab_c, reference(b"ab", b"c"));
    assert_eq!(a_bc, reference(b"a", b"bc"));
    assert_ne!(ab_c, a_bc, "the context boundary is not bound");
    store.delete_database().await.expect("cleanup");
}

/// Oracle 3: RFC 8032 test 1, and an independent verifier.
#[wasm_bindgen_test]
async fn ed25519_signs_the_rfc8032_vector_and_dalek_verifies() {
    // PKCS#8 v1 for Ed25519: the fixed 16-byte prefix, then the 32-byte seed
    let mut pkcs8 = hex("302e020100300506032b657004220420");
    pkcs8.extend(hex(RFC8032_SECRET));
    let store = WebCryptoStore::import_known(
        &db("sign"),
        KnownKeys {
            generation: 1,
            seal: [1; 32],
            mac: [2; 32],
            sign_pkcs8: Some(pkcs8),
        },
    )
    .await
    .expect("import");
    assert_eq!(
        store.verifying_key(1).await.expect("public").to_vec(),
        hex(RFC8032_PUBLIC)
    );
    assert_eq!(
        store.sign(1, b"").await.expect("sign").to_vec(),
        hex(RFC8032_SIG)
    );

    let message = b"another message";
    let signature = store.sign(1, message).await.expect("sign");
    let public: [u8; 32] = hex(RFC8032_PUBLIC).try_into().expect("32");
    let verifier = ed25519_dalek::VerifyingKey::from_bytes(&public).expect("public key");
    verifier
        .verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))
        .expect("dalek verifies the store's signature");

    // the native identity stack: alice-sign from the same seed has the same public key, its
    // verifier accepts the store's signature, and the store accepts alice-sign's signature
    let seed: [u8; 32] = hex(RFC8032_SECRET).try_into().expect("32");
    let native = alice_sign::KeyPair::from_seed(&seed);
    assert_eq!(*native.public().as_bytes(), public);
    assert!(
        native
            .public()
            .verify_strict(message, &alice_sign::Signature(signature)),
        "alice-sign rejects the store's signature"
    );
    let native_signature = native.sign(b"signed natively");
    assert!(
        WebCryptoStore::verify(&public, b"signed natively", &native_signature.0)
            .await
            .expect("verify"),
        "the store rejects alice-sign's signature"
    );
    assert!(
        !WebCryptoStore::verify(&public, b"signed nativelY", &native_signature.0)
            .await
            .expect("verify"),
        "the store accepts a signature over another message"
    );
    store.delete_database().await.expect("cleanup");
}

/// Oracle 4: a changed tag, associated data or generation does not open.
#[wasm_bindgen_test]
async fn tampered_values_do_not_open() {
    let store = WebCryptoStore::open(&db("tamper")).await.expect("open");
    let g1 = store.rotate().await.expect("rotate");
    let g2 = store.rotate().await.expect("rotate");
    let (g, sealed) = seal_now(&store, b"aad", b"secret").await.expect("seal");
    assert_eq!(g, g2);
    let mut tag = sealed.clone();
    *tag.last_mut().expect("tag") ^= 1;
    assert!(
        store.open(g, b"aad", &tag).await.is_err(),
        "a changed tag opened"
    );
    assert!(
        store.open(g, b"aaD", &sealed).await.is_err(),
        "other associated data opened"
    );
    assert!(
        store.open(g1, b"aad", &sealed).await.is_err(),
        "another generation opened"
    );
    let mut renamed = sealed.clone();
    renamed[4..8].copy_from_slice(&g1.to_be_bytes());
    assert!(
        store.open(g1, b"aad", &renamed).await.is_err(),
        "a relabelled value opened"
    );
    assert!(
        store.open(g, b"aad", &renamed).await.is_err(),
        "a value whose header names another generation opened with its own key"
    );
    assert_eq!(
        store.open(g, b"aad", &sealed).await.expect("open"),
        b"secret"
    );
    store.delete_database().await.expect("cleanup");
}

/// Oracle 5: rotation keeps old generations readable, and the error kinds are those of
/// `KeyProvider`.
#[wasm_bindgen_test]
async fn generations_rotate_and_report_the_key_provider_errors() {
    let store = WebCryptoStore::open(&db("generations"))
        .await
        .expect("open");
    assert!(matches!(
        seal_now(&store, b"", b"x").await,
        Err(KeyOpsError::Key(KeyProviderError::Unavailable(_)))
    ));
    let g1 = store.rotate().await.expect("rotate");
    let (_, old) = seal_now(&store, b"", b"old").await.expect("seal");
    let g2 = store.rotate().await.expect("rotate");
    assert_eq!(g2, g1 + 1);
    let (current, _) = seal_now(&store, b"", b"new").await.expect("seal");
    assert_eq!(current, g2);
    assert_eq!(store.open(g1, b"", &old).await.expect("old opens"), b"old");
    assert_eq!(
        store.open(0, b"", &old).await,
        Err(KeyOpsError::Key(KeyProviderError::UnknownGeneration(0)))
    );
    assert_eq!(
        store.open(g2 + 5, b"", &old).await,
        Err(KeyOpsError::Key(KeyProviderError::UnknownGeneration(
            g2 + 5
        )))
    );
    store.remove(g1).await.expect("remove");
    assert!(matches!(
        store.open(g1, b"", &old).await,
        Err(KeyOpsError::Key(KeyProviderError::Irrecoverable(_)))
    ));
    store.delete_database().await.expect("cleanup");
}

/// Oracle 6: a generation that reached its seal limit is not sealed with again, and the
/// count survives reopening the database.
#[wasm_bindgen_test]
async fn a_generation_stops_sealing_at_its_limit_across_a_reopen() {
    let store = WebCryptoStore::open_with_seal_limit(&db("limit"), 3)
        .await
        .expect("open");
    let g1 = store.rotate().await.expect("rotate");
    for _ in 0..2 {
        assert_eq!(seal_now(&store, b"", b"x").await.expect("seal").0, g1);
    }
    store.close();
    let store = WebCryptoStore::open_with_seal_limit(&db("limit"), 3)
        .await
        .expect("reopen");
    assert_eq!(seal_now(&store, b"", b"x").await.expect("third seal").0, g1);
    assert!(
        matches!(
            seal_now(&store, b"", b"x").await,
            Err(KeyOpsError::Key(KeyProviderError::Unavailable(_)))
        ),
        "a fourth seal under the same generation"
    );
    assert!(
        matches!(
            store.seal(g1, b"", b"x").await,
            Err(KeyOpsError::Key(KeyProviderError::Unavailable(_)))
        ),
        "a seal naming the exhausted generation directly"
    );
    let g2 = store.rotate().await.expect("rotate");
    assert_eq!(seal_now(&store, b"", b"x").await.expect("seal").0, g2);
    store.delete_database().await.expect("cleanup");
}

/// Oracle 7: a fresh store over the same database opens what an earlier one sealed, once
/// every handle of the earlier one is gone.
#[wasm_bindgen_test]
async fn a_reopened_database_opens_what_was_sealed_before() {
    let (g, sealed, tag) = {
        let store = WebCryptoStore::open(&db("reopen")).await.expect("open");
        store.rotate().await.expect("rotate");
        let (g, sealed) = seal_now(&store, b"aad", b"kept across a reload")
            .await
            .expect("seal");
        let tag = store.mac(g, b"ctx", b"name").await.expect("mac");
        store.close();
        (g, sealed, tag)
    };
    let store = WebCryptoStore::open(&db("reopen")).await.expect("reopen");
    assert_eq!(
        store.open(g, b"aad", &sealed).await.expect("open"),
        b"kept across a reload"
    );
    assert_eq!(
        store.mac(g, b"ctx", b"name").await.expect("mac"),
        tag,
        "the MAC key persisted"
    );
    store.delete_database().await.expect("cleanup");
}

/// Oracle 8: without `IndexedDB` the store is unavailable, and says so.
#[wasm_bindgen_test]
async fn no_indexeddb_is_unavailable_not_a_panic() {
    let global = js_sys::global();
    let saved = js_sys::Reflect::get(&global, &"indexedDB".into()).expect("read");
    // shadow the property for this test only (a private window may have none)
    js_sys::Reflect::define_property(
        &global.clone().unchecked_into::<js_sys::Object>(),
        &"indexedDB".into(),
        &js_sys::Object::from_entries(&js_sys::Array::of2(
            &js_sys::Array::of2(&"value".into(), &wasm_bindgen::JsValue::UNDEFINED),
            &js_sys::Array::of2(&"configurable".into(), &true.into()),
        ))
        .expect("descriptor"),
    )
    .expect("shadow indexedDB");
    let result = WebCryptoStore::open(&db("none")).await;
    js_sys::Reflect::define_property(
        &global.clone().unchecked_into::<js_sys::Object>(),
        &"indexedDB".into(),
        &js_sys::Object::from_entries(&js_sys::Array::of2(
            &js_sys::Array::of2(&"value".into(), &saved),
            &js_sys::Array::of2(&"configurable".into(), &true.into()),
        ))
        .expect("descriptor"),
    )
    .expect("restore indexedDB");
    assert!(
        matches!(
            result,
            Err(KeyOpsError::Key(KeyProviderError::Unavailable(_)))
        ),
        "{:?}",
        result.err()
    );
}

/// Oracle 9: `import_known` never replaces a generation that exists, live or removed (that would
/// make everything sealed under it unopenable); the value sealed before still opens.
#[wasm_bindgen_test]
async fn importing_over_an_existing_generation_is_refused() {
    let store = WebCryptoStore::open(&db("import-over"))
        .await
        .expect("open");
    let g1 = store.rotate().await.expect("rotate");
    let (_, sealed) = seal_now(&store, b"aad", b"kept").await.expect("seal");
    let g2 = store.rotate().await.expect("rotate");
    store.remove(g2).await.expect("remove");
    for g in [g1, g2] {
        let replaced = WebCryptoStore::import_known(
            &db("import-over"),
            KnownKeys {
                generation: g,
                seal: [9; 32],
                mac: [9; 32],
                sign_pkcs8: None,
            },
        )
        .await;
        assert!(
            matches!(
                replaced,
                Err(KeyOpsError::Key(KeyProviderError::Unavailable(_)))
            ),
            "import over generation {g} was not refused"
        );
    }
    assert_eq!(
        store.open(g1, b"aad", &sealed).await.expect("still opens"),
        b"kept"
    );
    assert!(matches!(
        store.open(g2, b"aad", &sealed).await,
        Err(KeyOpsError::Key(KeyProviderError::Irrecoverable(_)))
    ));
    store.delete_database().await.expect("cleanup");
}

/// Oracle 10: two connections (two tabs) rotating at the same time get two different
/// generations, and each one's key is the one stored (a value sealed by either opens from the
/// other connection).
#[wasm_bindgen_test]
async fn two_tabs_rotating_at_once_get_different_generations() {
    let a = WebCryptoStore::open(&db("two-tabs")).await.expect("open a");
    let b = WebCryptoStore::open(&db("two-tabs")).await.expect("open b");
    let (ga, gb) = futures::join!(a.rotate(), b.rotate());
    let (ga, gb) = (ga.expect("rotate a"), gb.expect("rotate b"));
    assert_ne!(ga, gb, "both tabs took generation {ga}");
    let sealed_a = a.seal(ga, b"", b"from a").await.expect("seal a");
    let sealed_b = b.seal(gb, b"", b"from b").await.expect("seal b");
    assert_eq!(
        b.open(ga, b"", &sealed_a).await.expect("b opens a"),
        b"from a"
    );
    assert_eq!(
        a.open(gb, b"", &sealed_b).await.expect("a opens b"),
        b"from b"
    );
    b.close();
    a.delete_database().await.expect("cleanup");
}

/// Oracle 11: the seal count is exact under concurrent seals from two connections: with a limit
/// of 6, exactly 6 of 12 concurrent seals succeed.
#[wasm_bindgen_test]
async fn concurrent_seals_never_exceed_the_limit() {
    let a = WebCryptoStore::open_with_seal_limit(&db("count"), 6)
        .await
        .expect("open a");
    let g = a.rotate().await.expect("rotate");
    let b = WebCryptoStore::open_with_seal_limit(&db("count"), 6)
        .await
        .expect("open b");
    let seals = (0..6).flat_map(|_| [a.seal(g, b"", b"x"), b.seal(g, b"", b"x")]);
    let results = futures::future::join_all(seals).await;
    let ok = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(ok, 6, "{ok} of 12 seals succeeded under a limit of 6");
    b.close();
    a.delete_database().await.expect("cleanup");
}

// ---- floors: `meta` key `floor/<name>` holding [hi, lo], raised in one readwrite transaction.
// The laws are those of `floor_laws` (written out here because the browser store is async), and
// the browser stores JavaScript numbers: values from 2^53 on are refused (`OutOfRange`).

use alice_os_keystore::{FloorError, FloorName};

fn floor_name(s: &str) -> FloorName {
    FloorName::new(s).unwrap()
}

/// A fresh database of its own (a leftover of an earlier run removed first)
async fn fresh(name: &str) -> WebCryptoStore {
    WebCryptoStore::open(&db(name))
        .await
        .expect("open")
        .delete_database()
        .await
        .expect("delete");
    WebCryptoStore::open(&db(name)).await.expect("open")
}

#[wasm_bindgen_test]
async fn floor_raise_then_read_and_a_lower_raise_is_ignored() {
    let store = fresh("floor-laws").await;
    let n = floor_name("relay-a");
    assert_eq!(store.read_floor(&n).await.unwrap(), None);
    assert_eq!(store.raise_floor(&n, (3, 7)).await.unwrap(), (3, 7));
    assert_eq!(store.read_floor(&n).await.unwrap(), Some((3, 7)));
    assert_eq!(store.raise_floor(&n, (3, 8)).await.unwrap(), (3, 8));
    assert_eq!(store.raise_floor(&n, (4, 0)).await.unwrap(), (4, 0));
    assert_eq!(store.raise_floor(&n, (3, 9)).await.unwrap(), (4, 0));
    assert_eq!(store.raise_floor(&n, (0, 0)).await.unwrap(), (4, 0));
    assert_eq!(store.read_floor(&n).await.unwrap(), Some((4, 0)));
    store.delete_database().await.expect("cleanup");
}

#[wasm_bindgen_test]
async fn floor_names_are_isolated_and_one_counter_is_n_0() {
    let store = fresh("floor-names").await;
    let a = floor_name("x");
    let b = floor_name("x-1");
    assert_eq!(store.raise_floor(&a, (9, 9)).await.unwrap(), (9, 9));
    assert_eq!(store.read_floor(&b).await.unwrap(), None);
    let c = floor_name("sealed-store-1");
    for i in 1..=5 {
        assert_eq!(store.raise_floor(&c, (i, 0)).await.unwrap(), (i, 0));
    }
    assert_eq!(store.read_floor(&c).await.unwrap(), Some((5, 0)));
    assert_eq!(store.read_floor(&a).await.unwrap(), Some((9, 9)));
    store.delete_database().await.expect("cleanup");
}

#[wasm_bindgen_test]
async fn floor_values_from_2_pow_53_are_refused_and_change_nothing() {
    let store = fresh("floor-range").await;
    let n = floor_name("wide");
    let top = (1u64 << 53) - 1;
    assert_eq!(store.raise_floor(&n, (top, top)).await.unwrap(), (top, top));
    for bad in [(1u64 << 53, 0), (0, 1u64 << 53), (u64::MAX, u64::MAX)] {
        assert_eq!(
            store.raise_floor(&n, bad).await,
            Err(FloorError::OutOfRange)
        );
    }
    assert_eq!(store.read_floor(&n).await.unwrap(), Some((top, top)));
    store.delete_database().await.expect("cleanup");
}

#[wasm_bindgen_test]
async fn a_floor_survives_a_reopen_and_is_gone_with_the_database() {
    let n = floor_name("kept");
    let store = fresh("floor-reopen").await;
    store.raise_floor(&n, (6, 1)).await.unwrap();
    store.close();
    let store = WebCryptoStore::open(&db("floor-reopen"))
        .await
        .expect("reopen");
    assert_eq!(store.read_floor(&n).await.unwrap(), Some((6, 1)));
    // the limit: clearing the site's data (here: deleting the database) removes the floor
    store.delete_database().await.expect("delete");
    let store = WebCryptoStore::open(&db("floor-reopen"))
        .await
        .expect("reopen");
    assert_eq!(store.read_floor(&n).await.unwrap(), None);
    store.delete_database().await.expect("cleanup");
}

#[wasm_bindgen_test]
async fn two_tabs_raising_at_once_keep_the_largest() {
    let n = floor_name("tabs");
    let a = fresh("floor-tabs").await;
    let b = WebCryptoStore::open(&db("floor-tabs")).await.expect("open");
    let raises = (1..=10u64).map(|i| {
        let s = if i % 2 == 0 { &a } else { &b };
        let n = n.clone();
        async move { s.raise_floor(&n, (i, 0)).await.unwrap() }
    });
    futures::future::join_all(raises).await;
    assert_eq!(a.read_floor(&n).await.unwrap(), Some((10, 0)));
    b.close();
    a.delete_database().await.expect("cleanup");
}

#[wasm_bindgen::prelude::wasm_bindgen(
    inline_js = "export function put_meta_raw(dbName, key, value) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(dbName);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const d = open.result;
      const tx = d.transaction('meta', 'readwrite');
      tx.objectStore('meta').put(value, key);
      tx.oncomplete = () => { d.close(); resolve(); };
      tx.onerror = () => { d.close(); reject(tx.error); };
    };
  });
}"
)]
extern "C" {
    fn put_meta_raw(db: &str, key: &str, value: wasm_bindgen::JsValue) -> js_sys::Promise;
}

/// Negative: a stored floor that is not two safe integers (corruption, another encoding) is an
/// error on read and on raise, never "never raised", and a raise writes nothing over it
#[wasm_bindgen_test]
async fn a_malformed_stored_floor_is_an_error_and_is_not_overwritten() {
    let store = fresh("floor-malformed").await;
    let n = floor_name("relay-m");
    let malformed: [wasm_bindgen::JsValue; 4] = [
        "9-9".into(),
        js_sys::Array::of1(&5.into()).into(),
        js_sys::Array::of2(&(-1).into(), &0.into()).into(),
        js_sys::Array::of2(&9_007_199_254_740_992_f64.into(), &0.into()).into(),
    ];
    let mut compared = 0;
    for value in malformed {
        JsFuture::from(put_meta_raw(&db("floor-malformed"), "floor/relay-m", value))
            .await
            .expect("put raw");
        assert_eq!(
            store.read_floor(&n).await,
            Err(FloorError::Unavailable("stored floor is malformed"))
        );
        assert_eq!(
            store.raise_floor(&n, (1, 0)).await,
            Err(FloorError::Unavailable("stored floor is malformed"))
        );
        // still malformed: nothing was written over it
        assert!(store.read_floor(&n).await.is_err());
        compared += 1;
    }
    assert_eq!(compared, 4);
    store.delete_database().await.expect("cleanup");
}
