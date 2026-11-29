//! Pieces made before a FROST upgrade must keep signing after it, and a device on the old library
//! must still sign together with one on the new (the box and the phones do not update at once).
//!
//! `vectors/frost-2.2.json` was written by this test on `frost-secp256k1-tr` 2.2
//! (`KEYKIN_WRITE_VECTORS=1 cargo test --test compat`). The key in it is made up here and belongs to
//! no account. Every check reads the old outputs and asks the current library for the same ones.

use k256::elliptic_curve::group::GroupEncoding;
use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::{ProjectivePoint, Scalar};
use keykin_frost as kf;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/frost-2.2.json");

fn h(label: &str) -> [u8; 32] { Sha256::digest(label.as_bytes()).into() }
fn sc(label: &str) -> Scalar { Option::from(Scalar::from_repr(h(label).into())).expect("in range") }
fn idx(i: u64) -> String { let mut b = [0u8; 32]; b[24..].copy_from_slice(&i.to_be_bytes()); hex::encode(b) }
fn pt(p: ProjectivePoint) -> String { hex::encode(p.to_affine().to_bytes()) }
fn s(v: &Value, k: &str) -> String { v[k].as_str().unwrap_or_else(|| panic!("{k}")).to_string() }

/// A made-up line `f(x) = a0 + a1·x` with `a0·G` at even y, as Keykin holds one (SPEC §1).
fn line() -> (Scalar, Scalar) {
    let mut a0 = sc("keykin frost compat test key: no account has this");
    if bool::from((ProjectivePoint::GENERATOR * a0).to_affine().y_is_odd()) { a0 = -a0; }
    (a0, sc("keykin frost compat test slope"))
}
fn piece(a0: Scalar, a1: Scalar, i: u64) -> String { hex::encode((a0 + a1 * Scalar::from(i)).to_bytes()) }

/// Everything the library gives for fixed inputs: share points, a signing round, a key generation.
fn outputs() -> Value {
    let (a0, a1) = line();
    let g = ProjectivePoint::GENERATOR;
    let c = serde_json::to_string(&[pt(g * a0), pt(g * a1)]).unwrap();
    let ids = [1u64, 2, 3, 5];
    let points: Vec<Value> = ids.iter().map(|&i| json!([idx(i), kf::share_point(&c, &idx(i)).unwrap()])).collect();
    let shares: Vec<Value> = ids.iter().map(|&i| json!([idx(i), piece(a0, a1, i)])).collect();

    let msg = hex::encode(h("an event id"));
    let (i1, i3) = (idx(1), idx(3));
    let r1: Value = serde_json::from_str(&kf::commit(&c, &i1, &piece(a0, a1, 1), &hex::encode(h("hedge 1"))).unwrap()).unwrap();
    let r3: Value = serde_json::from_str(&kf::commit(&c, &i3, &piece(a0, a1, 3), &hex::encode(h("hedge 3"))).unwrap()).unwrap();
    let commits = serde_json::to_string(&[&r1["commit"], &r3["commit"]]).unwrap();
    let z1 = kf::sign(&c, &i1, &piece(a0, a1, 1), &s(&r1, "nonces"), &msg, &commits).unwrap();
    let z3 = kf::sign(&c, &i3, &piece(a0, a1, 3), &s(&r3, "nonces"), &msg, &commits).unwrap();
    let sig = kf::aggregate(&c, &msg, &commits, &serde_json::to_string(&[[&i1, &z1], [&i3, &z3]]).unwrap()).unwrap();

    // A key generation between index 1 and index 2, every step kept so another version can finish it.
    let (d1, d2) = (idx(1), idx(2));
    let p1a: Value = serde_json::from_str(&kf::dkg_part1(&d1, 2, 2, &hex::encode(h("dkg hedge 1"))).unwrap()).unwrap();
    let p1b: Value = serde_json::from_str(&kf::dkg_part1(&d2, 2, 2, &hex::encode(h("dkg hedge 2"))).unwrap()).unwrap();
    let p2a: Value = serde_json::from_str(&kf::dkg_part2(&s(&p1a, "secret"), &json!([[&d2, p1b["package"]]]).to_string()).unwrap()).unwrap();
    let p2b: Value = serde_json::from_str(&kf::dkg_part2(&s(&p1b, "secret"), &json!([[&d1, p1a["package"]]]).to_string()).unwrap()).unwrap();
    let to = |p: &Value, who: &str| p["packages"].as_array().unwrap().iter().find(|x| x[0] == who).unwrap()[1].clone();
    let p3a: Value = serde_json::from_str(&kf::dkg_part3(&s(&p2a, "secret"), &json!([[&d2, p1b["package"]]]).to_string(), &json!([[&d2, to(&p2b, &d1)]]).to_string()).unwrap()).unwrap();
    let p3b: Value = serde_json::from_str(&kf::dkg_part3(&s(&p2b, "secret"), &json!([[&d1, p1a["package"]]]).to_string(), &json!([[&d1, to(&p2a, &d2)]]).to_string()).unwrap()).unwrap();

    json!({
        "note": "Made by frost/tests/compat.rs on frost-secp256k1-tr 2.2. A made-up key, no account's.",
        "commitment": c, "shares": shares, "points": points,
        "sign": { "msg": msg, "r1": r1, "r3": r3, "z1": z1, "z3": z3, "sig": sig },
        "dkg": { "p1a": p1a, "p1b": p1b, "p2a": p2a, "p2b": p2b, "p3a": p3a, "p3b": p3b },
    })
}

fn old() -> Value { serde_json::from_str(&std::fs::read_to_string(PATH).expect("vectors/frost-2.2.json")).unwrap() }

#[test]
fn write_or_match() {
    let now = outputs();
    if std::env::var("KEYKIN_WRITE_VECTORS").is_ok() {
        std::fs::write(PATH, serde_json::to_string_pretty(&now).unwrap() + "\n").unwrap();
        return;
    }
    let was = old();
    // Same pieces, same share points: nothing stored needs to change.
    assert_eq!(now["commitment"], was["commitment"]);
    assert_eq!(now["shares"], was["shares"]);
    assert_eq!(now["points"], was["points"]);
    // Same nonces from the same hedge, same partials, same signature: old and new devices sign together.
    assert_eq!(now["sign"], was["sign"]);
    // Same key-generation packages on the wire, so a device still on the old library can make a key with a
    // box on the new one, and the other way round. (Secret packages stay on their device; they are checked
    // by `old_key_generation_finishes`.)
    for p in ["p1a", "p1b"] { assert_eq!(now["dkg"][p]["package"], was["dkg"][p]["package"], "{p}"); }
    for p in ["p2a", "p2b"] { assert_eq!(now["dkg"][p]["packages"], was["dkg"][p]["packages"], "{p}"); }
    for p in ["p3a", "p3b"] { assert_eq!(now["dkg"][p], was["dkg"][p], "{p}"); }
}

/// Old pieces sign with the current library, and an old device's partial joins a new device's.
#[test]
fn old_pieces_sign() {
    let was = old();
    let c = s(&was, "commitment");
    let w = &was["sign"];
    let msg = s(w, "msg");
    let share = |i: usize| was["shares"][i][1].as_str().unwrap().to_string();
    let commits = serde_json::to_string(&[&w["r1"]["commit"], &w["r3"]["commit"]]).unwrap();
    // Index 3's partial was made by the old library; index 1 signs now, from its old nonces.
    let z1 = kf::sign(&c, &idx(1), &share(0), &s(&w["r1"], "nonces"), &msg, &commits).unwrap();
    assert!(kf::verify_partial(&c, &msg, &commits, &idx(3), &s(w, "z3")).unwrap());
    assert!(kf::verify_partial(&c, &msg, &commits, &idx(1), &z1).unwrap());
    let sig = kf::aggregate(&c, &msg, &commits, &serde_json::to_string(&[[idx(1), z1], [idx(3), s(w, "z3")]]).unwrap()).unwrap();
    assert_eq!(sig, s(w, "sig"));
    // A fresh round with the backup seat's old piece (index 5) and the box's (index 2).
    let r2: Value = serde_json::from_str(&kf::commit(&c, &idx(2), &share(1), &hex::encode(h("fresh 2"))).unwrap()).unwrap();
    let r5: Value = serde_json::from_str(&kf::commit(&c, &idx(5), &share(3), &hex::encode(h("fresh 5"))).unwrap()).unwrap();
    let commits = serde_json::to_string(&[&r2["commit"], &r5["commit"]]).unwrap();
    let z2 = kf::sign(&c, &idx(2), &share(1), &s(&r2, "nonces"), &msg, &commits).unwrap();
    let z5 = kf::sign(&c, &idx(5), &share(3), &s(&r5, "nonces"), &msg, &commits).unwrap();
    kf::aggregate(&c, &msg, &commits, &serde_json::to_string(&[[idx(2), z2], [idx(5), z5]]).unwrap()).unwrap();
}

/// A key generation started on the old library finishes on the current one, and gives the same key.
#[test]
fn old_key_generation_finishes() {
    let d = &old()["dkg"];
    let (d1, d2) = (idx(1), idx(2));
    let to = |p: &Value, who: &str| p["packages"].as_array().unwrap().iter().find(|x| x[0] == who).unwrap()[1].clone();
    // Index 1's round 2 from its old secret and index 2's old package; then its part 3 from old packages only.
    kf::dkg_part2(&s(&d["p1a"], "secret"), &json!([[&d2, d["p1b"]["package"]]]).to_string()).unwrap();
    let p3a: Value = serde_json::from_str(&kf::dkg_part3(&s(&d["p2a"], "secret"),
        &json!([[&d2, d["p1b"]["package"]]]).to_string(), &json!([[&d2, to(&d["p2b"], &d1)]]).to_string()).unwrap()).unwrap();
    assert_eq!(p3a, d["p3a"]);
    // Index 2 on the current library, against index 1's old packages, reaches the same key.
    let p1b: Value = serde_json::from_str(&kf::dkg_part1(&d2, 2, 2, &hex::encode(h("dkg hedge 2"))).unwrap()).unwrap();
    let p2b: Value = serde_json::from_str(&kf::dkg_part2(&s(&p1b, "secret"), &json!([[&d1, d["p1a"]["package"]]]).to_string()).unwrap()).unwrap();
    let p3b: Value = serde_json::from_str(&kf::dkg_part3(&s(&p2b, "secret"),
        &json!([[&d1, d["p1a"]["package"]]]).to_string(), &json!([[&d1, to(&d["p2a"], &d2)]]).to_string()).unwrap()).unwrap();
    assert_eq!(p3b["groupX"], d["p3a"]["groupX"]);
    assert_eq!(p3b["points"], d["p3a"]["points"]);
}

/// Repair still makes the piece the line gives, from old pieces.
#[test]
fn repair_from_old_pieces() {
    let was = old();
    let c = s(&was, "commitment");
    let (a0, a1) = line();
    let helpers = serde_json::to_string(&[idx(1), idx(2)]).unwrap();
    let newcomer = idx(9);
    let mut for_helper: Vec<Vec<String>> = vec![vec![], vec![]];
    for (k, i) in [1u64, 2].iter().enumerate() {
        let out: Vec<(String, String)> = serde_json::from_str(&kf::repair_step1(&c, &helpers, &idx(*i), was["shares"][k][1].as_str().unwrap(), &newcomer).unwrap()).unwrap();
        for (j, (_, delta)) in out.into_iter().enumerate() { for_helper[j].push(delta); }
    }
    let sigmas: Vec<String> = for_helper.iter().map(|d| kf::repair_step2(&serde_json::to_string(d).unwrap()).unwrap()).collect();
    let share = kf::repair_step3(&c, &serde_json::to_string(&sigmas).unwrap(), &newcomer).unwrap();
    assert_eq!(share, piece(a0, a1, 9));
}
