use crate::{
    BrowserCookie, BrowserOrigin, CookieName, CookiePolicyError, CookieVisibility, SameSite,
};
use std::{error::Error, fmt};

/// Validated secure and loopback cookie names for one logical browser credential.
///
/// HTTPS origins select the secure name and rely on [`BrowserCookie`] to require
/// its case-sensitive `__Host-` prefix. Explicit loopback HTTP origins select
/// the fallback name and rely on [`BrowserCookie`] to reject every reserved
/// secure prefix. Applications keep the names explicit while Butter owns the
/// origin-dependent selection.
///
/// ```
/// use butter_security_web::{
///     BrowserCookieNameProfile, BrowserOrigin, CookieVisibility, SameSite,
/// };
///
/// let names = BrowserCookieNameProfile::new(
///     "__Host-example_session",
///     "example_session",
/// )?;
/// let secure = names.cookie(
///     &BrowserOrigin::https("https://app.example")?,
///     SameSite::Lax,
///     CookieVisibility::HttpOnly,
/// )?;
/// let local = names.cookie(
///     &BrowserOrigin::loopback_http("http://127.0.0.1:4200")?,
///     SameSite::Lax,
///     CookieVisibility::HttpOnly,
/// )?;
///
/// assert_eq!(secure.name().as_str(), "__Host-example_session");
/// assert!(secure.is_secure());
/// assert_eq!(local.name().as_str(), "example_session");
/// assert!(!local.is_secure());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[must_use = "retain the origin-aware cookie names"]
pub struct BrowserCookieNameProfile {
    secure: CookieName,
    loopback: CookieName,
}

impl BrowserCookieNameProfile {
    /// Validates both case-sensitive names without selecting an origin.
    pub fn new(
        secure: impl Into<Box<str>>,
        loopback: impl Into<Box<str>>,
    ) -> Result<Self, CookieNameProfileError> {
        let secure =
            CookieName::new(secure).map_err(|_| CookieNameProfileError::InvalidSecureName)?;
        let loopback =
            CookieName::new(loopback).map_err(|_| CookieNameProfileError::InvalidLoopbackName)?;
        if secure == loopback {
            return Err(CookieNameProfileError::NamesMustDiffer);
        }
        let secure_origin = BrowserOrigin::https("https://cookie-profile.invalid")
            .map_err(|_| CookieNameProfileError::InvalidSecurePolicy)?;
        let _ = BrowserCookie::new(
            &secure_origin,
            secure.clone(),
            SameSite::Lax,
            CookieVisibility::HttpOnly,
        )
        .map_err(|_| CookieNameProfileError::InvalidSecurePolicy)?;
        let loopback_origin = BrowserOrigin::loopback_http("http://127.0.0.1")
            .map_err(|_| CookieNameProfileError::InvalidLoopbackPolicy)?;
        let _ = BrowserCookie::new(
            &loopback_origin,
            loopback.clone(),
            SameSite::Lax,
            CookieVisibility::HttpOnly,
        )
        .map_err(|_| CookieNameProfileError::InvalidLoopbackPolicy)?;
        Ok(Self { secure, loopback })
    }

    /// Returns the configured HTTPS cookie name.
    pub const fn secure_name(&self) -> &CookieName {
        &self.secure
    }

    /// Returns the configured loopback HTTP fallback name.
    pub const fn loopback_name(&self) -> &CookieName {
        &self.loopback
    }

    /// Selects by trusted origin and applies the complete upstream cookie policy.
    pub fn cookie(
        &self,
        origin: &BrowserOrigin,
        same_site: SameSite,
        visibility: CookieVisibility,
    ) -> Result<BrowserCookie, CookiePolicyError> {
        let name = if origin.is_secure() {
            self.secure.clone()
        } else {
            self.loopback.clone()
        };
        BrowserCookie::new(origin, name, same_site, visibility)
    }
}

/// Invalid origin-aware cookie-name profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CookieNameProfileError {
    /// HTTPS name was not a valid HTTP cookie-name token.
    InvalidSecureName,
    /// Loopback fallback was not a valid HTTP cookie-name token.
    InvalidLoopbackName,
    /// Distinct origins must not accidentally share one serialized name.
    NamesMustDiffer,
    /// HTTPS name violated secure browser-cookie policy.
    InvalidSecurePolicy,
    /// Loopback name violated development browser-cookie policy.
    InvalidLoopbackPolicy,
}

impl fmt::Display for CookieNameProfileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidSecureName => "invalid secure cookie name",
            Self::InvalidLoopbackName => "invalid loopback cookie name",
            Self::NamesMustDiffer => "secure and loopback cookie names must differ",
            Self::InvalidSecurePolicy => "secure cookie name violates HTTPS policy",
            Self::InvalidLoopbackPolicy => "loopback cookie name violates development policy",
        })
    }
}

impl Error for CookieNameProfileError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> BrowserCookieNameProfile {
        BrowserCookieNameProfile::new("__Host-console", "console").expect("static cookie profile")
    }

    #[test]
    fn selects_secure_and_loopback_names_without_weakening_policy() {
        let profile = profile();
        let secure = profile
            .cookie(
                &BrowserOrigin::https("https://app.example").expect("HTTPS origin"),
                SameSite::Lax,
                CookieVisibility::HttpOnly,
            )
            .expect("secure cookie");
        let loopback = profile
            .cookie(
                &BrowserOrigin::loopback_http("http://127.0.0.1:4200").expect("loopback origin"),
                SameSite::Lax,
                CookieVisibility::HttpOnly,
            )
            .expect("loopback cookie");

        assert_eq!(secure.name(), profile.secure_name());
        assert_eq!(secure.name().as_str(), "__Host-console");
        assert!(secure.is_secure());
        assert_eq!(loopback.name(), profile.loopback_name());
        assert_eq!(loopback.name().as_str(), "console");
        assert!(!loopback.is_secure());
    }

    #[test]
    fn invalid_name_for_an_origin_fails_during_profile_construction() {
        assert_eq!(
            BrowserCookieNameProfile::new("console", "local_console")
                .expect_err("HTTPS must require __Host-"),
            CookieNameProfileError::InvalidSecurePolicy
        );
        assert_eq!(
            BrowserCookieNameProfile::new("__Host-console", "__Secure-local_console",)
                .expect_err("loopback must reject reserved secure prefixes"),
            CookieNameProfileError::InvalidLoopbackPolicy
        );
    }

    #[test]
    fn rejects_invalid_or_identical_profile_names() {
        assert_eq!(
            BrowserCookieNameProfile::new("bad name", "local")
                .expect_err("secure name must reject spaces"),
            CookieNameProfileError::InvalidSecureName
        );
        assert_eq!(
            BrowserCookieNameProfile::new("__Host-console", "bad name")
                .expect_err("loopback name must reject spaces"),
            CookieNameProfileError::InvalidLoopbackName
        );
        assert_eq!(
            BrowserCookieNameProfile::new("same", "same").expect_err("profile names must differ"),
            CookieNameProfileError::NamesMustDiffer
        );
    }
}
