//! OAuth clients, token families and access tokens; only token hashes are kept.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::util::{
    is_id, lock, new_id, now_secs, random_token, sha256_b64, upgrade_grant, upgrade_id,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    pub client_id: String,
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RefreshRec {
    client_id: String,
    family: String,
    scope: String,
    /// Workspaces the owner granted at approval; never empty for a usable token.
    #[serde(default)]
    workspaces: Vec<String>,
    /// When the owner approved this connector (0 for tokens from before).
    #[serde(default)]
    since: u64,
    expires_at: u64,
    used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRec {
    pub client_id: String,
    pub family: String,
    pub scope: String,
    #[serde(default)]
    pub workspaces: Vec<String>,
    pub expires_at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Persisted {
    clients: HashMap<String, Client>,
    refresh: HashMap<String, RefreshRec>,
    access: HashMap<String, AccessRec>,
}

#[derive(Debug, Clone)]
pub struct Pending {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub scope: String,
    pub created: u64,
    /// Set when the owner approves.
    pub workspaces: Vec<String>,
}

#[derive(Debug, Clone)]
struct CodeRec {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    scope: String,
    workspaces: Vec<String>,
    expires_at: u64,
}

#[derive(Default)]
struct Inner {
    p: Persisted,
    pending: HashMap<String, Pending>,
    codes: HashMap<String, CodeRec>,
}

pub struct Store {
    inner: Mutex<Inner>,
    path: Option<PathBuf>,
    pub access_ttl: u64,
    pub refresh_ttl: u64,
    pub max_clients: usize,
}

/// One approval: a token family. Its id is the family id.
pub struct Connector {
    pub id: String,
    pub client: Client,
    pub since: u64,
    pub workspaces: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    pub refresh_token: String,
    pub scope: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GrantError {
    InvalidGrant(&'static str),
    InvalidClient,
}

const CODE_TTL: u64 = 60;
const PENDING_TTL: u64 = 600;
/// Open consent pages; plenty for one owner, and a flood has to outpace the
/// 10-minute TTL by more than 1.5 requests a second to push one out.
const MAX_PENDING: usize = 1000;
/// Used refresh tokens kept per family to detect reuse of a stolen one.
const KEEP_USED_REFRESH: usize = 8;
/// Connectors (token families) kept per client; the oldest is revoked.
const MAX_FAMILIES_PER_CLIENT: usize = 20;

impl Store {
    pub fn open(
        path: Option<PathBuf>,
        access_ttl: u64,
        refresh_ttl: u64,
        max_clients: usize,
    ) -> anyhow::Result<Self> {
        let mut p: Persisted = match &path {
            Some(p) if p.exists() => {
                crate::util::check_private_file(p)?;
                serde_json::from_str(&std::fs::read_to_string(p)?)?
            }
            _ => Persisted::default(),
        };
        // Connector and workspace ids from before 8-character ids are
        // upgraded the same way in every process.
        let mut moved = false;
        let recs = p
            .refresh
            .values_mut()
            .map(|r| (&mut r.family, &mut r.workspaces))
            .chain(
                p.access
                    .values_mut()
                    .map(|a| (&mut a.family, &mut a.workspaces)),
            );
        for (f, ws) in recs {
            if !is_id(f) {
                *f = upgrade_id(f);
                moved = true;
            }
            for k in ws.iter_mut() {
                let up = upgrade_grant(k);
                if up != *k {
                    *k = up;
                    moved = true;
                }
            }
        }
        let store = Self {
            inner: Mutex::new(Inner {
                p,
                ..Default::default()
            }),
            path,
            access_ttl,
            refresh_ttl,
            max_clients,
        };
        if moved {
            store.save(&mut lock(&store.inner));
        }
        Ok(store)
    }

    fn save(&self, inner: &mut Inner) {
        let now = now_secs();
        inner.p.access.retain(|_, a| a.expires_at > now);
        inner.p.refresh.retain(|_, r| r.expires_at > now);
        if let Some(path) = &self.path {
            match serde_json::to_vec(&inner.p) {
                Ok(data) => {
                    if let Err(e) = crate::util::write_private_atomic(path, &data) {
                        tracing::error!("saving OAuth state: {e}");
                    }
                }
                Err(e) => tracing::error!("serializing OAuth state: {e}"),
            }
        }
    }

    /// Make room for one more client: evict the oldest one without live tokens.
    fn make_room(&self, g: &mut Inner) -> Result<(), &'static str> {
        if g.p.clients.len() < self.max_clients {
            return Ok(());
        }
        let live: std::collections::HashSet<&str> =
            g.p.refresh
                .values()
                .map(|r| r.client_id.as_str())
                .chain(g.p.access.values().map(|a| a.client_id.as_str()))
                .collect();
        let victim =
            g.p.clients
                .values()
                .filter(|c| !live.contains(c.client_id.as_str()))
                .min_by_key(|c| c.created_at)
                .map(|c| c.client_id.clone())
                .ok_or("too many registered clients")?;
        g.p.clients.remove(&victim);
        Ok(())
    }

    pub fn register(
        &self,
        client_name: Option<String>,
        redirect_uris: Vec<String>,
    ) -> Result<Client, &'static str> {
        let mut g = lock(&self.inner);
        self.make_room(&mut g)?;
        let client_id = loop {
            let id = new_id();
            if !g.p.clients.contains_key(&id) {
                break id;
            }
        };
        let client = Client {
            client_id,
            client_name: client_name.map(|n| n.chars().take(100).collect()),
            redirect_uris,
            created_at: now_secs(),
        };
        g.p.clients.insert(client.client_id.clone(), client.clone());
        self.save(&mut g);
        Ok(client)
    }

    /// A Client ID Metadata Document client (its id is an https URL), built
    /// without storing anything: `/authorize` is unauthenticated, so a client
    /// is only persisted once the owner approves it ([`Store::approve_cimd`]).
    pub fn cimd(client_id: &str) -> Client {
        let name = if client_id == "https://claude.ai/oauth/claude-code-client-metadata" {
            Some("Claude Code".to_string())
        } else {
            url::Url::parse(client_id)
                .ok()
                .and_then(|u| u.host_str().map(String::from))
        };
        Client {
            client_id: client_id.to_string(),
            client_name: name,
            redirect_uris: vec![],
            created_at: now_secs(),
        }
    }

    /// Persist an approved CIMD client together with the redirect URI the
    /// owner approved, so the refresh grant can re-check it against the
    /// allowlist later (like a registered client).
    pub fn approve_cimd(&self, client_id: &str, redirect_uri: &str) -> Result<(), &'static str> {
        let mut g = lock(&self.inner);
        if !g.p.clients.contains_key(client_id) {
            self.make_room(&mut g)?;
        }
        let c =
            g.p.clients
                .entry(client_id.to_string())
                .or_insert_with(|| Self::cimd(client_id));
        if !c.redirect_uris.iter().any(|u| u == redirect_uri) {
            if c.redirect_uris.len() >= 5 {
                c.redirect_uris.remove(0);
            }
            c.redirect_uris.push(redirect_uri.to_string());
        }
        self.save(&mut g);
        Ok(())
    }

    pub fn client(&self, client_id: &str) -> Option<Client> {
        lock(&self.inner).p.clients.get(client_id).cloned()
    }

    pub fn create_pending(&self, p: Pending) -> String {
        let mut g = lock(&self.inner);
        let now = now_secs();
        g.pending
            .retain(|_, v| now.saturating_sub(v.created) < PENDING_TTL);
        // Bounded, but never wiped: drop only the oldest request, so a flood of
        // /authorize calls cannot cancel the owner's consent page.
        while g.pending.len() >= MAX_PENDING {
            let Some(oldest) = g
                .pending
                .iter()
                .min_by_key(|(_, v)| v.created)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            g.pending.remove(&oldest);
        }
        let id = random_token(24);
        g.pending.insert(id.clone(), p);
        id
    }

    pub fn pending(&self, id: &str) -> Option<Pending> {
        lock(&self.inner)
            .pending
            .get(id)
            .filter(|p| now_secs().saturating_sub(p.created) < PENDING_TTL)
            .cloned()
    }

    pub fn take_pending(&self, id: &str) -> Option<Pending> {
        lock(&self.inner)
            .pending
            .remove(id)
            .filter(|p| now_secs().saturating_sub(p.created) < PENDING_TTL)
    }

    pub fn issue_code(&self, p: &Pending) -> String {
        let code = random_token(32);
        let mut g = lock(&self.inner);
        let now = now_secs();
        g.codes.retain(|_, c| c.expires_at > now);
        g.codes.insert(
            sha256_b64(&code),
            CodeRec {
                client_id: p.client_id.clone(),
                redirect_uri: p.redirect_uri.clone(),
                code_challenge: p.code_challenge.clone(),
                scope: p.scope.clone(),
                workspaces: p.workspaces.clone(),
                expires_at: now + CODE_TTL,
            },
        );
        code
    }

    fn mint(
        &self,
        g: &mut Inner,
        client_id: &str,
        family: &str,
        scope: &str,
        workspaces: &[String],
        since: u64,
    ) -> TokenResponse {
        let now = now_secs();
        let access = random_token(32);
        let refresh = random_token(32);
        g.p.access.insert(
            sha256_b64(&access),
            AccessRec {
                client_id: client_id.into(),
                family: family.into(),
                scope: scope.into(),
                workspaces: workspaces.to_vec(),
                expires_at: now + self.access_ttl,
            },
        );
        g.p.refresh.insert(
            sha256_b64(&refresh),
            RefreshRec {
                client_id: client_id.into(),
                family: family.into(),
                scope: scope.into(),
                workspaces: workspaces.to_vec(),
                since,
                expires_at: now + self.refresh_ttl,
                used: false,
            },
        );
        TokenResponse {
            access_token: access,
            token_type: "Bearer",
            expires_in: self.access_ttl,
            refresh_token: refresh,
            scope: scope.into(),
        }
    }

    pub fn exchange_code(
        &self,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        verifier: &str,
    ) -> Result<TokenResponse, GrantError> {
        let mut g = lock(&self.inner);
        let rec = g
            .codes
            .remove(&sha256_b64(code))
            .ok_or(GrantError::InvalidGrant("unknown or used code"))?;
        if rec.expires_at <= now_secs() {
            return Err(GrantError::InvalidGrant("code expired"));
        }
        if !g.p.clients.contains_key(client_id) {
            return Err(GrantError::InvalidClient);
        }
        if rec.client_id != client_id {
            return Err(GrantError::InvalidGrant(
                "code was issued to another client",
            ));
        }
        if rec.redirect_uri != redirect_uri {
            return Err(GrantError::InvalidGrant("redirect_uri mismatch"));
        }
        let vlen = verifier.len();
        if !(43..=128).contains(&vlen)
            || !verifier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        {
            return Err(GrantError::InvalidGrant("malformed code_verifier"));
        }
        if !crate::util::ct_eq(&sha256_b64(verifier), &rec.code_challenge) {
            return Err(GrantError::InvalidGrant("PKCE verification failed"));
        }
        // Each approval starts a family; a client keeps its newest few.
        let mut fams: Vec<(u64, String)> = Vec::new();
        for r in g.p.refresh.values().filter(|r| r.client_id == client_id) {
            match fams.iter_mut().find(|(_, f)| *f == r.family) {
                Some(e) => e.0 = e.0.max(r.expires_at),
                None => fams.push((r.expires_at, r.family.clone())),
            }
        }
        if fams.len() >= MAX_FAMILIES_PER_CLIENT {
            fams.sort_unstable();
            for (_, f) in &fams[..=fams.len() - MAX_FAMILIES_PER_CLIENT] {
                g.p.refresh.retain(|_, r| r.family != *f);
                g.p.access.retain(|_, a| a.family != *f);
            }
        }
        let family = loop {
            let id = new_id();
            if !g.p.refresh.values().any(|r| r.family == id) {
                break id;
            }
        };
        tracing::info!("new connector {family} for {client_id}");
        let resp = self.mint(
            &mut g,
            client_id,
            &family,
            &rec.scope,
            &rec.workspaces,
            now_secs(),
        );
        self.save(&mut g);
        Ok(resp)
    }

    /// Rotating refresh tokens with reuse detection: presenting an already-used
    /// refresh token revokes its whole family (all access + refresh tokens).
    pub fn refresh(
        &self,
        refresh_token: &str,
        client_id: &str,
    ) -> Result<TokenResponse, GrantError> {
        let mut g = lock(&self.inner);
        let h = sha256_b64(refresh_token);
        let rec =
            g.p.refresh
                .get(&h)
                .cloned()
                .ok_or(GrantError::InvalidGrant("unknown refresh token"))?;
        if rec.client_id != client_id {
            return Err(GrantError::InvalidGrant(
                "refresh token was issued to another client",
            ));
        }
        if rec.used {
            let fam = rec.family;
            g.p.refresh.retain(|_, r| r.family != fam);
            g.p.access.retain(|_, a| a.family != fam);
            self.save(&mut g);
            tracing::warn!(client_id, "refresh token reuse detected; family revoked");
            return Err(GrantError::InvalidGrant("refresh token reuse detected"));
        }
        if rec.expires_at <= now_secs() {
            return Err(GrantError::InvalidGrant("refresh token expired"));
        }
        if rec.workspaces.is_empty() {
            return Err(GrantError::InvalidGrant(
                "no workspace granted; connect again",
            ));
        }
        if let Some(r) = g.p.refresh.get_mut(&h) {
            r.used = true;
        }
        // Old access tokens of this family are retired on rotation, and only
        // the newest used refresh tokens are kept for reuse detection, so an
        // hourly refresh does not grow state.json for 30 days.
        let fam = rec.family.clone();
        g.p.access.retain(|_, a| a.family != fam);
        let mut used: Vec<(u64, String)> =
            g.p.refresh
                .iter()
                .filter(|(_, r)| r.family == fam && r.used)
                .map(|(k, r)| (r.expires_at, k.clone()))
                .collect();
        if used.len() > KEEP_USED_REFRESH {
            used.sort_unstable();
            for (_, k) in &used[..used.len() - KEEP_USED_REFRESH] {
                g.p.refresh.remove(k);
            }
        }
        let resp = self.mint(
            &mut g,
            client_id,
            &rec.family,
            &rec.scope,
            &rec.workspaces,
            rec.since,
        );
        self.save(&mut g);
        Ok(resp)
    }

    pub fn validate_access(&self, token: &str) -> Option<AccessRec> {
        let g = lock(&self.inner);
        let rec = g.p.access.get(&sha256_b64(token))?;
        if rec.expires_at <= now_secs() || !g.p.clients.contains_key(&rec.client_id) {
            return None;
        }
        Some(rec.clone())
    }

    /// The workspaces a family's working tokens grant; None when none works.
    pub fn family_grant(&self, family: &str) -> Option<Vec<String>> {
        let g = lock(&self.inner);
        let now = now_secs();
        let live = |id: &str| g.p.clients.contains_key(id);
        g.p.access
            .values()
            .find(|a| a.family == family && a.expires_at > now && live(&a.client_id))
            .map(|a| a.workspaces.clone())
            .or_else(|| {
                g.p.refresh
                    .values()
                    .find(|r| {
                        r.family == family && !r.used && r.expires_at > now && live(&r.client_id)
                    })
                    .map(|r| r.workspaces.clone())
            })
    }

    /// Change the workspaces a connector grants, at once and without a new
    /// approval. False for an unknown connector.
    pub fn set_workspaces(&self, family: &str, workspaces: &[String]) -> bool {
        let mut g = lock(&self.inner);
        if !g.p.refresh.values().any(|r| r.family == family) {
            return false;
        }
        for r in g.p.refresh.values_mut().filter(|r| r.family == family) {
            r.workspaces = workspaces.to_vec();
        }
        for a in g.p.access.values_mut().filter(|a| a.family == family) {
            a.workspaces = workspaces.to_vec();
        }
        self.save(&mut g);
        true
    }

    /// Sign out one connector: drop all its tokens.
    pub fn revoke(&self, family: &str) -> bool {
        let mut g = lock(&self.inner);
        let known = g.p.refresh.values().any(|r| r.family == family);
        g.p.refresh.retain(|_, r| r.family != family);
        g.p.access.retain(|_, a| a.family != family);
        self.save(&mut g);
        known
    }

    /// Every connector that can still refresh, oldest first.
    pub fn connectors(&self) -> Vec<Connector> {
        let g = lock(&self.inner);
        let now = now_secs();
        let mut out: Vec<Connector> = vec![];
        for r in g.p.refresh.values() {
            if r.used || r.expires_at <= now || out.iter().any(|c| c.id == r.family) {
                continue;
            }
            let Some(client) = g.p.clients.get(&r.client_id) else {
                continue;
            };
            let mut workspaces = r.workspaces.clone();
            workspaces.sort();
            out.push(Connector {
                id: r.family.clone(),
                client: client.clone(),
                since: r.since,
                workspaces,
            });
        }
        out.sort_by(|a, b| (a.since, &a.id).cmp(&(b.since, &b.id)));
        out
    }

    pub fn revoke_all(&self) {
        let mut g = lock(&self.inner);
        g.p.access.clear();
        g.p.refresh.clear();
        g.codes.clear();
        g.pending.clear();
        self.save(&mut g);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(s: &Store) -> (String, TokenResponse) {
        let c = s
            .register(
                Some("Claude".into()),
                vec!["https://claude.ai/api/mcp/auth_callback".into()],
            )
            .unwrap();
        let verifier = "a".repeat(50);
        let p = Pending {
            client_id: c.client_id.clone(),
            redirect_uri: c.redirect_uris[0].clone(),
            state: None,
            code_challenge: sha256_b64(&verifier),
            scope: "mcp".into(),
            created: now_secs(),
            workspaces: vec!["w".into()],
        };
        let code = s.issue_code(&p);
        let t = s
            .exchange_code(&code, &c.client_id, &c.redirect_uris[0], &verifier)
            .unwrap();
        assert!(s
            .exchange_code(&code, &c.client_id, &c.redirect_uris[0], &verifier)
            .is_err());
        (c.client_id, t)
    }

    #[test]
    fn pkce_mismatch_rejected() {
        let s = Store::open(None, 3600, 3600, 5).unwrap();
        let c = s
            .register(None, vec!["https://claude.ai/api/mcp/auth_callback".into()])
            .unwrap();
        let p = Pending {
            client_id: c.client_id.clone(),
            redirect_uri: c.redirect_uris[0].clone(),
            state: None,
            code_challenge: sha256_b64(&"b".repeat(50)),
            scope: "mcp".into(),
            created: now_secs(),
            workspaces: vec!["w".into()],
        };
        let code = s.issue_code(&p);
        assert_eq!(
            s.exchange_code(&code, &c.client_id, &c.redirect_uris[0], &"a".repeat(50))
                .unwrap_err(),
            GrantError::InvalidGrant("PKCE verification failed")
        );
    }

    #[test]
    fn refresh_rotation_and_reuse_detection() {
        let s = Store::open(None, 3600, 3600, 5).unwrap();
        let (cid, t1) = flow(&s);
        assert!(s.validate_access(&t1.access_token).is_some());
        let t2 = s.refresh(&t1.refresh_token, &cid).unwrap();
        assert!(
            s.validate_access(&t1.access_token).is_none(),
            "old access retired"
        );
        assert!(s.validate_access(&t2.access_token).is_some());
        // Replaying the first refresh token kills the family.
        assert!(s.refresh(&t1.refresh_token, &cid).is_err());
        assert!(s.validate_access(&t2.access_token).is_none());
        assert!(s.refresh(&t2.refresh_token, &cid).is_err());
    }

    #[test]
    fn persisted_hashes_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let s = Store::open(Some(path.clone()), 3600, 3600, 5).unwrap();
        let (_, t) = flow(&s);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&t.access_token));
        assert!(!text.contains(&t.refresh_token));
        let s2 = Store::open(Some(path), 3600, 3600, 5).unwrap();
        assert!(s2.validate_access(&t.access_token).is_some());
    }

    #[test]
    fn set_workspaces_changes_every_connection() {
        let s = Store::open(None, 3600, 3600, 5).unwrap();
        let (cid, ta) = flow(&s);
        let fam = s.validate_access(&ta.access_token).unwrap().family;
        assert!(s.set_workspaces(&fam, &["x@1".into(), "y@2".into()]));
        assert_eq!(
            s.validate_access(&ta.access_token).unwrap().workspaces,
            vec!["x@1".to_string(), "y@2".to_string()]
        );
        assert_eq!(s.family_grant(&fam).unwrap().len(), 2);
        let t2 = s.refresh(&ta.refresh_token, &cid).unwrap();
        assert_eq!(
            s.validate_access(&t2.access_token)
                .unwrap()
                .workspaces
                .len(),
            2
        );
        assert!(!s.set_workspaces("nope", &["x@1".into()]));
    }

    #[test]
    fn one_app_can_have_several_connectors() {
        let s = Store::open(None, 3600, 3600, 5).unwrap();
        let c = s
            .register(
                Some("Claude Code".into()),
                vec!["http://localhost/cb".into()],
            )
            .unwrap();
        let approve = || {
            let verifier = "v".repeat(50);
            let p = Pending {
                client_id: c.client_id.clone(),
                redirect_uri: c.redirect_uris[0].clone(),
                state: None,
                code_challenge: sha256_b64(&verifier),
                scope: "mcp".into(),
                created: now_secs(),
                workspaces: vec!["w@1".into()],
            };
            let code = s.issue_code(&p);
            let t = s
                .exchange_code(&code, &c.client_id, &c.redirect_uris[0], &verifier)
                .unwrap();
            (s.validate_access(&t.access_token).unwrap().family, t)
        };
        let (a, ta) = approve();
        let (b, tb) = approve();
        assert_ne!(a, b);
        assert!(is_id(&a) && is_id(&b));
        let list = s.connectors();
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|x| x.since > 0));
        assert!(s.set_workspaces(&a, &["x@2".into()]));
        assert_eq!(s.family_grant(&a).unwrap(), ["x@2"]);
        assert_eq!(s.family_grant(&b).unwrap(), ["w@1"]);
        assert!(s.revoke(&a));
        assert!(s.validate_access(&ta.access_token).is_none());
        assert!(s.validate_access(&tb.access_token).is_some());
        assert!(!s.set_workspaces(&a, &["x@2".into()]));
    }

    #[test]
    fn old_ids_get_stable_short_ids() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let s = Store::open(Some(path.clone()), 3600, 3600, 5).unwrap();
        let (_, t) = flow(&s);
        for r in lock(&s.inner).p.refresh.values_mut() {
            r.family = "Old-family_id12".into();
            r.workspaces = vec!["api@Ab-9_xYz".into()];
        }
        for a in lock(&s.inner).p.access.values_mut() {
            a.family = "Old-family_id12".into();
            a.workspaces = vec!["api@Ab-9_xYz".into()];
        }
        s.save(&mut lock(&s.inner));
        let a = Store::open(Some(path.clone()), 3600, 3600, 5).unwrap();
        let rec = a.validate_access(&t.access_token).unwrap();
        assert!(is_id(&rec.family), "{}", rec.family);
        let want = format!("api@{}", upgrade_id("Ab-9_xYz"));
        assert_eq!(rec.workspaces, vec![want.clone()]);
        let b = Store::open(Some(path), 3600, 3600, 5).unwrap();
        assert_eq!(b.connectors()[0].id, rec.family);
        assert_eq!(b.connectors()[0].workspaces, vec![want]);
        assert!(is_id(&b.connectors()[0].client.client_id));
    }

    #[test]
    fn revoke_all_works() {
        let s = Store::open(None, 3600, 3600, 5).unwrap();
        let (_, t) = flow(&s);
        s.revoke_all();
        assert!(s.validate_access(&t.access_token).is_none());
    }

    #[test]
    fn grants_follow_tokens_and_revoke_one_connector() {
        let s = Store::open(None, 3600, 3600, 5).unwrap();
        let (a, ta) = flow(&s);
        let (b, tb) = flow(&s);
        assert_eq!(
            s.validate_access(&ta.access_token).unwrap().workspaces,
            ["w"]
        );
        let t2 = s.refresh(&ta.refresh_token, &a).unwrap();
        assert_eq!(
            s.validate_access(&t2.access_token).unwrap().workspaces,
            ["w"]
        );
        assert_eq!(s.connectors().len(), 2);
        let fam = s.validate_access(&t2.access_token).unwrap().family;
        assert!(s.family_grant(&fam).is_some());
        assert!(s.revoke(&fam));
        assert!(s.family_grant(&fam).is_none());
        assert!(s.validate_access(&t2.access_token).is_none());
        assert!(s.validate_access(&tb.access_token).is_some());
        assert_eq!(s.connectors()[0].client.client_id, b);
    }

    #[test]
    fn tokens_from_before_workspaces_must_reconnect() {
        let s = Store::open(None, 3600, 3600, 5).unwrap();
        let (a, t) = flow(&s);
        for r in lock(&s.inner).p.refresh.values_mut() {
            r.workspaces.clear();
        }
        assert!(s.refresh(&t.refresh_token, &a).is_err());
    }

    #[test]
    fn pending_is_bounded_without_wiping() {
        let s = Store::open(None, 3600, 3600, 5).unwrap();
        let mk = |created| Pending {
            client_id: "c".into(),
            redirect_uri: "r".into(),
            state: None,
            code_challenge: "x".into(),
            scope: "mcp".into(),
            created,
            workspaces: vec![],
        };
        let now = now_secs();
        let first = s.create_pending(mk(now - 5));
        let mut last = String::new();
        for _ in 0..MAX_PENDING + 3 {
            last = s.create_pending(mk(now));
        }
        assert!(s.pending(&first).is_none(), "oldest is evicted");
        assert!(s.pending(&last).is_some(), "the rest stay");
        assert_eq!(lock(&s.inner).pending.len(), MAX_PENDING);
    }

    #[test]
    fn cimd_clients_persist_only_on_approval() {
        let s = Store::open(None, 3600, 3600, 1).unwrap();
        let id = "https://claude.ai/oauth/claude-code-client-metadata";
        assert_eq!(Store::cimd(id).client_name.as_deref(), Some("Claude Code"));
        assert!(s.client(id).is_none());
        s.approve_cimd(id, "http://localhost:1/cb").unwrap();
        s.approve_cimd(id, "http://localhost:1/cb").unwrap();
        assert_eq!(s.client(id).unwrap().redirect_uris.len(), 1);
        // max_clients = 1: an idle client is evicted to make room.
        s.approve_cimd("https://a.example/m", "http://localhost:2/cb")
            .unwrap();
        assert!(s.client(id).is_none());
    }

    #[test]
    fn token_state_stays_bounded() {
        let s = Store::open(None, 3600, 3600, 5).unwrap();
        let (cid, mut t) = flow(&s);
        for _ in 0..50 {
            t = s.refresh(&t.refresh_token, &cid).unwrap();
        }
        let n = lock(&s.inner).p.refresh.len();
        assert!(n <= KEEP_USED_REFRESH + 1, "{n} refresh records kept");
        // The newest token still works after the trimming.
        assert!(s.validate_access(&t.access_token).is_some());
    }
}
