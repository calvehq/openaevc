//! Namespace authority view over a transaction (current state including staged writes).

use crate::authority::AuthorityView;
use crate::protocol::{
    err, Digest, GrantId, NamespaceId, Principal, PrincipalId, ProtocolError, SignedGrant,
};

use crate::runtime::records::{self, GrantRecord};
use crate::runtime::tx::Tx;

pub(crate) struct NsView<'t, 'a> {
    pub tx: &'t Tx<'a>,
    pub roots: Vec<PrincipalId>,
}

impl AuthorityView for NsView<'_, '_> {
    fn namespace(&self) -> NamespaceId {
        self.tx.ns
    }

    fn roots(&self) -> &[PrincipalId] {
        &self.roots
    }

    // The infallible methods exist for API compatibility only and fail closed; authorization
    // uses the `try_` lookups, which propagate storage and integrity errors.
    fn principal(&self, id: &PrincipalId) -> Option<Principal> {
        self.try_principal(id).ok().flatten()
    }

    fn grant(&self, digest: &Digest) -> Option<SignedGrant> {
        self.try_grant(digest).ok().flatten()
    }

    fn grants_for_subject(&self, subject: &PrincipalId) -> Vec<(Digest, SignedGrant)> {
        self.try_grants_for_subject(subject).unwrap_or_default()
    }

    fn is_revoked(&self, id: &GrantId) -> bool {
        self.try_is_revoked(id).unwrap_or(true)
    }

    fn try_principal(&self, id: &PrincipalId) -> Result<Option<Principal>, ProtocolError> {
        self.tx
            .peek(records::PRINCIPAL, &records::key(&self.tx.ns, id))
    }

    /// Only grants issued in this Namespace (`IssueCapabilityGrant`) resolve: an imported
    /// `capability_grant` object is inert data and never acts as a parent (AEVC-XCH-0003).
    fn try_grant(&self, digest: &Digest) -> Result<Option<SignedGrant>, ProtocolError> {
        let Some(obj) = self.tx.load_object(digest)? else {
            return Ok(None);
        };
        let g: SignedGrant = obj
            .body()
            .map_err(|_| err::integrity(format!("grant object {digest} is malformed")))?;
        let rec: Option<GrantRecord> = self
            .tx
            .peek(records::GRANT, &records::key(&self.tx.ns, g.body.id))?;
        Ok(rec.filter(|r| r.digest == *digest).map(|r| r.grant))
    }

    fn try_grants_for_subject(
        &self,
        subject: &PrincipalId,
    ) -> Result<Vec<(Digest, SignedGrant)>, ProtocolError> {
        Ok(self
            .tx
            .peek_list::<GrantRecord>(records::GRANT, &records::prefix(&self.tx.ns))?
            .into_iter()
            .filter(|(_, g)| &g.grant.body.subject == subject)
            .map(|(_, g)| (g.digest, g.grant))
            .collect())
    }

    fn try_is_revoked(&self, id: &GrantId) -> Result<bool, ProtocolError> {
        Ok(self
            .tx
            .peek::<GrantRecord>(records::GRANT, &records::key(&self.tx.ns, id))?
            .is_some_and(|g| g.revoked))
    }
}
