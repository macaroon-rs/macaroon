use crate::crypto;
use crate::{Caveat, Macaroon, MacaroonError, MacaroonKey, Result};
use std::collections::BTreeSet;
use std::collections::HashMap;

/// A general satisfier. Returns `true` if it accepts the caveat predicate.
///
/// It is trusted on its own: if it returns `true`, the caveat is satisfied. It
/// must return `false` for any predicate it does not fully recognise and parse.
pub type VerifyFunc = fn(&[u8]) -> bool;

/// Verifies a macaroon and its discharges against a set of satisfiers.
///
/// Satisfiers say which caveat predicates are acceptable. They are not
/// requirements: [`verify`](Verifier::verify) succeeds when every caveat in the
/// macaroon is accepted by at least one satisfier, and satisfiers that match no
/// caveat are ignored. A macaroon with no caveats therefore passes any
/// verifier. See the [crate documentation](crate#verification-semantics) for
/// why this is safe and what it means for applications.
#[derive(Default)]
pub struct Verifier {
    exact: BTreeSet<Vec<u8>>,
    general: Vec<VerifyFunc>,
}

impl Verifier {
    /// Verifies `m` against the root `key`, using `discharges` for its
    /// third-party caveats.
    ///
    /// Succeeds when the signature chain is valid, every first-party caveat
    /// (in `m` and in each discharge) is accepted by at least one satisfier,
    /// every third-party caveat has a matching bound discharge, and every
    /// discharge was used.
    pub fn verify(&self, m: &Macaroon, key: &MacaroonKey, discharges: Vec<Macaroon>) -> Result<()> {
        let mut discharge_set = discharges
            .iter()
            .map(|d| (d.identifier().to_vec(), d.clone()))
            .collect::<HashMap<Vec<u8>, Macaroon>>();
        self.verify_with_sig(&m.signature, m, key, &mut discharge_set)?;
        // Now check that all discharges were used
        if !discharge_set.is_empty() {
            return Err(MacaroonError::DischargeNotUsed);
        }
        Ok(())
    }

    fn verify_with_sig(
        &self,
        root_sig: &MacaroonKey,
        m: &Macaroon,
        key: &MacaroonKey,
        discharge_set: &mut HashMap<Vec<u8>, Macaroon>,
    ) -> Result<()> {
        let mut sig = crypto::hmac(key, &m.identifier());
        for c in m.caveats() {
            sig = match &c {
                Caveat::ThirdParty(tp) => {
                    let caveat_key = crypto::decrypt_key(&sig, tp.verifier_id())?;
                    let dm = discharge_set.remove(tp.id()).ok_or_else(|| MacaroonError::CaveatNotSatisfied("no discharge macaroon found (or discharge has already been used) for third-party caveat".to_string()))?;
                    self.verify_with_sig(root_sig, &dm, &caveat_key, discharge_set)?;
                    c.sign(&sig)
                }
                Caveat::FirstParty(fp) => {
                    // This checks exact caveats first and then general second
                    // if it fails due to logic short circuiting
                    if !(self.exact.contains(fp.predicate()) || self.verify_general(fp.predicate()))
                    {
                        // If both failed, it means we weren't successful at either
                        return Err(MacaroonError::CaveatNotSatisfied(format!(
                            "first party caveat not satisfied: {}",
                            String::from_utf8_lossy(fp.predicate())
                        )));
                    }
                    c.sign(&sig)
                }
            };
        }
        // If the root sig equals the newly generated sig, that means we reached
        // the end of the line and we are ok to return
        if root_sig == &sig {
            return Ok(());
        }
        // Check the bound signature equals the signature of the discharge
        // macaroon
        let zero_key: MacaroonKey = [0; 32].into();
        let bound_sig = crypto::hmac2(&zero_key, root_sig, &sig);
        if bound_sig != m.signature {
            return Err(MacaroonError::InvalidSignature);
        }
        Ok(())
    }

    /// Accepts any first-party caveat whose predicate equals `b`.
    ///
    /// This does not require the caveat to be present. A macaroon without it
    /// still verifies.
    pub fn satisfy_exact(&mut self, b: impl AsRef<[u8]>) {
        self.exact.insert(b.as_ref().to_vec());
    }

    /// Accepts any first-party caveat for which `f` returns `true`.
    ///
    /// A caveat accepted by `f` is satisfied regardless of the exact
    /// satisfiers and the other general satisfiers.
    pub fn satisfy_general(&mut self, f: VerifyFunc) {
        self.general.push(f)
    }

    fn verify_general(&self, value: &[u8]) -> bool {
        for f in self.general.iter() {
            if f(value) {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    extern crate time;

    use super::Verifier;
    use crate::{Macaroon, MacaroonError, MacaroonKey};

    #[test]
    fn test_simple_macaroon() {
        let key = MacaroonKey::generate(b"this is the key");
        let macaroon = Macaroon::create(None, &key, "testing").unwrap();
        let verifier = Verifier::default();
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap();
    }

    #[test]
    fn test_simple_macaroon_bad_verifier_key() {
        let macaroon = Macaroon::create(None, &MacaroonKey::generate(b"key"), "testing").unwrap();
        let key = MacaroonKey::generate(b"this is not the key");
        let verifier = Verifier::default();
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap_err();
    }

    #[test]
    fn test_macaroon_exact_caveat() {
        let key = MacaroonKey::generate(b"this is the key");
        let mut macaroon = Macaroon::create(None, &key, "testing").unwrap();
        macaroon.add_first_party_caveat("account = 3735928559");
        let mut verifier = Verifier::default();
        verifier.satisfy_exact("account = 3735928559");
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap()
    }

    #[test]
    fn test_macaroon_exact_caveat_wrong_verifier() {
        let key = MacaroonKey::generate(b"this is the key");
        let mut macaroon = Macaroon::create(None, &key, "testing").unwrap();
        macaroon.add_first_party_caveat("account = 3735928559");
        let mut verifier = Verifier::default();
        verifier.satisfy_exact("account = 0000000000");
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap_err();
    }

    #[test]
    fn test_macaroon_exact_caveat_wrong_context() {
        let key = MacaroonKey::generate(b"this is the key");
        let mut macaroon = Macaroon::create(None, &key, "testing").unwrap();
        macaroon.add_first_party_caveat("account = 3735928559");
        let verifier = Verifier::default();
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap_err();
    }

    #[test]
    fn test_macaroon_two_exact_caveats() {
        let key = MacaroonKey::generate(b"this is the key");
        let mut macaroon = Macaroon::create(None, &key, "testing").unwrap();
        macaroon.add_first_party_caveat("account = 3735928559");
        macaroon.add_first_party_caveat("user = alice");
        let mut verifier = Verifier::default();
        verifier.satisfy_exact("account = 3735928559");
        verifier.satisfy_exact("user = alice");
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap()
    }

    #[test]
    fn test_macaroon_two_exact_caveats_incomplete_verifier() {
        let key = MacaroonKey::generate(b"this is the key");
        let mut macaroon = Macaroon::create(None, &key, "testing").unwrap();
        macaroon.add_first_party_caveat("account = 3735928559");
        macaroon.add_first_party_caveat("user = alice");
        let mut verifier = Verifier::default();
        verifier.satisfy_exact("account = 3735928559");
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap_err();
        let mut verifier = Verifier::default();
        verifier.satisfy_exact("user = alice");
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap_err();
    }

    fn after_time_verifier(caveat: &[u8]) -> bool {
        if !caveat.starts_with(b"time > ") {
            return false;
        }
        let strcaveat = match std::str::from_utf8(caveat) {
            Ok(s) => s,
            Err(_) => return false,
        };

        let format = time::format_description::parse_borrowed::<1>(
            "[year]-[month]-[day]T[hour]:[minute][offset_hour sign:mandatory][offset_minute]",
        )
        .unwrap();
        match time::OffsetDateTime::parse(&strcaveat[7..], &format) {
            Ok(compare) => time::OffsetDateTime::now_utc() > compare,
            Err(_) => false,
        }
    }

    #[test]
    fn test_macaroon_two_exact_and_one_general_caveat() {
        let key = MacaroonKey::generate(b"this is the key");
        let mut macaroon =
            Macaroon::create(Some("http://example.org/".into()), &key, "keyid").unwrap();
        macaroon.add_first_party_caveat("account = 3735928559");
        macaroon.add_first_party_caveat("user = alice");
        macaroon.add_first_party_caveat("time > 2010-01-01T00:00+0000");
        let mut verifier = Verifier::default();
        verifier.satisfy_exact("account = 3735928559");
        verifier.satisfy_exact("user = alice");
        verifier.satisfy_general(after_time_verifier);
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap()
    }

    #[test]
    fn test_macaroon_two_exact_and_one_general_fails_general() {
        let key = MacaroonKey::generate(b"this is the key");
        let mut macaroon =
            Macaroon::create(Some("http://example.org/".into()), &key, "keyid").unwrap();
        macaroon.add_first_party_caveat("account = 3735928559");
        macaroon.add_first_party_caveat("user = alice");
        macaroon.add_first_party_caveat("time > 3010-01-01T00:00+0000");
        let mut verifier = Verifier::default();
        verifier.satisfy_exact("account = 3735928559");
        verifier.satisfy_exact("user = alice");
        verifier.satisfy_general(after_time_verifier);
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap_err();
    }

    #[test]
    fn test_macaroon_two_exact_and_one_general_incomplete_verifier() {
        let key = MacaroonKey::generate(b"this is the key");
        let mut macaroon =
            Macaroon::create(Some("http://example.org/".into()), &key, "keyid").unwrap();
        macaroon.add_first_party_caveat("account = 3735928559");
        macaroon.add_first_party_caveat("user = alice");
        macaroon.add_first_party_caveat("time > 2010-01-01T00:00+0000");
        let mut verifier = Verifier::default();
        verifier.satisfy_exact("account = 3735928559");
        verifier.satisfy_exact("user = alice");
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap_err();
    }

    #[test]
    fn test_macaroon_third_party_caveat() {
        let root_key = MacaroonKey::generate(b"this is the key");
        let another_key = MacaroonKey::generate(b"this is another key");
        let mut macaroon =
            Macaroon::create(Some("http://example.org/".into()), &root_key, "keyid").unwrap();
        macaroon.add_third_party_caveat("http://auth.mybank/", &another_key, "other keyid");
        let mut discharge = Macaroon::create(
            Some("http://auth.mybank/".into()),
            &another_key,
            "other keyid",
        )
        .unwrap();
        discharge.add_first_party_caveat("time > 2010-01-01T00:00+0000");
        macaroon.bind(&mut discharge);
        let mut verifier = Verifier::default();
        verifier.satisfy_general(after_time_verifier);
        verifier
            .verify(&macaroon, &root_key, vec![discharge])
            .unwrap()
    }

    #[test]
    fn test_macaroon_third_party_caveat_with_cycle() {
        let root_key = MacaroonKey::generate(b"this is the key");
        let another_key = MacaroonKey::generate(b"this is another key");
        let mut macaroon =
            Macaroon::create(Some("http://example.org/".into()), &root_key, "keyid").unwrap();
        macaroon.add_third_party_caveat("http://auth.mybank/", &another_key, "other keyid");
        let mut discharge = Macaroon::create(
            Some("http://auth.mybank/".into()),
            &another_key,
            "other keyid",
        )
        .unwrap();
        discharge.add_third_party_caveat("http://auth.mybank/", &another_key, "other keyid");
        macaroon.bind(&mut discharge);
        let mut verifier = Verifier::default();
        verifier.satisfy_general(after_time_verifier);
        verifier
            .verify(&macaroon, &root_key, vec![discharge])
            .unwrap_err();
    }

    #[test]
    fn test_macaroon_third_party_unsatisfied() {
        let root_key = MacaroonKey::generate(b"this is the key");
        let another_key = MacaroonKey::generate(b"this is another key");
        let mut macaroon =
            Macaroon::create(Some("http://example.org/".into()), &root_key, "keyid").unwrap();

        // with no caveats, should verify fine
        let verifier = Verifier::default();
        verifier.verify(&macaroon, &root_key, vec![]).unwrap();

        // add a third party caveat but no satisfier, should fail
        macaroon.add_third_party_caveat("http://auth.mybank/", &another_key, "other keyid");
        assert!(matches!(
            verifier.verify(&macaroon, &root_key, vec![]),
            Err(MacaroonError::CaveatNotSatisfied(_))
        ));
    }

    // The tests below pin down the verification semantics described in the
    // crate docs: satisfiers allow caveats, they do not require them.

    #[test]
    fn test_exact_satisfiers_do_not_require_caveats() {
        let key = MacaroonKey::generate(b"this is the key");
        let mut verifier = Verifier::default();
        verifier.satisfy_exact("account = 3735928559");
        verifier.satisfy_exact("user = alice");

        let macaroon = Macaroon::create(None, &key, "testing").unwrap();
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap();

        let mut macaroon = Macaroon::create(None, &key, "testing").unwrap();
        macaroon.add_first_party_caveat("user = alice");
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap();
    }

    #[test]
    fn test_general_satisfier_accepts_caveat_no_exact_satisfier_matches() {
        let key = MacaroonKey::generate(b"this is the key");
        let mut macaroon =
            Macaroon::create(Some("http://example.org/".into()), &key, "keyid").unwrap();
        macaroon.add_first_party_caveat("account = 3735928559");
        macaroon.add_first_party_caveat("user = alice");
        macaroon.add_first_party_caveat("time > 2022-01-01T00:00+0000");
        let mut verifier = Verifier::default();
        verifier.satisfy_exact("account = 3735928559");
        verifier.satisfy_exact("user = alice");
        // Matches no caveat, so it has no effect.
        verifier.satisfy_exact("time > 3010-01-02T00:00+0000");
        verifier.satisfy_general(after_time_verifier);
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap();
    }

    fn reject_all_verifier(_: &[u8]) -> bool {
        false
    }

    #[test]
    fn test_one_general_satisfier_is_enough() {
        let key = MacaroonKey::generate(b"this is the key");
        let mut macaroon = Macaroon::create(None, &key, "testing").unwrap();
        macaroon.add_first_party_caveat("time > 2022-01-01T00:00+0000");
        let mut verifier = Verifier::default();
        verifier.satisfy_general(reject_all_verifier);
        verifier.satisfy_general(after_time_verifier);
        verifier
            .verify(&macaroon, &key, Default::default())
            .unwrap();
    }

    #[test]
    fn test_removing_a_caveat_invalidates_signature() {
        let key = MacaroonKey::generate(b"this is the key");
        let mut macaroon = Macaroon::create(None, &key, "testing").unwrap();
        macaroon.add_first_party_caveat("account = 3735928559");
        macaroon.add_first_party_caveat("user = alice");
        let mut verifier = Verifier::default();
        verifier.satisfy_exact("account = 3735928559");
        verifier.satisfy_exact("user = alice");

        for i in 0..macaroon.caveats.len() {
            let mut tampered = macaroon.clone();
            tampered.caveats.remove(i);
            assert!(matches!(
                verifier.verify(&tampered, &key, Default::default()),
                Err(MacaroonError::InvalidSignature)
            ));
        }

        let mut tampered = macaroon.clone();
        tampered.caveats.clear();
        assert!(matches!(
            verifier.verify(&tampered, &key, Default::default()),
            Err(MacaroonError::InvalidSignature)
        ));
    }
}
