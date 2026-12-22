//! A route's CORS policy (`middlewares.cors`): the preflight answer and
//! the `Access-Control-*` headers of every other one. See ADR G0015.

use crate::client::Body;
use crate::proxy::status;
use crate::router::CompiledRoute;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Response, StatusCode};
use ployrix_gateway_config::{Cors, CorsOrigin};

/// What an application may have set itself; the policy's take their place.
const ANSWERS: [HeaderName; 7] = [
    header::ACCESS_CONTROL_ALLOW_ORIGIN,
    header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
    header::ACCESS_CONTROL_ALLOW_METHODS,
    header::ACCESS_CONTROL_ALLOW_HEADERS,
    header::ACCESS_CONTROL_EXPOSE_HEADERS,
    header::ACCESS_CONTROL_MAX_AGE,
    HeaderName::from_static("access-control-allow-private-network"),
];

/// The request's `Origin` when the route's policy allows it. Boxed: most
/// requests carry none, and it is kept while the upstream answers.
pub(crate) type Asked = Option<Box<HeaderValue>>;

#[derive(Debug)]
pub(crate) struct Policy {
    /// Empty: any website, and every answer is the same.
    origins: Box<[CorsOrigin]>,
    credentials: bool,
    methods: Option<HeaderValue>,
    headers: Option<HeaderValue>,
    expose: Option<HeaderValue>,
    max_age: HeaderValue,
}

/// The method a CORS preflight asks about; `None` for any other request.
/// One that reaches a route with a policy is that route's own
/// ([`crate::router::Router::find`]).
#[inline]
pub(crate) fn preflight<'h>(method: &Method, h: &'h HeaderMap) -> Option<&'h [u8]> {
    if *method != Method::OPTIONS || !h.contains_key(header::ORIGIN) {
        return None;
    }
    h.get(header::ACCESS_CONTROL_REQUEST_METHOD)
        .map(HeaderValue::as_bytes)
}

/// Read before the request is handed on.
pub(crate) fn ask(route: &CompiledRoute, h: &HeaderMap) -> Asked {
    let p = route.middlewares.as_ref()?.cors.as_deref()?;
    p.allowed(h).map(|o| Box::new(o.clone()))
}

impl Policy {
    pub(crate) fn compile(c: &Cors) -> Result<Self, String> {
        let list = |l: &[String]| {
            (!l.is_empty())
                .then(|| HeaderValue::try_from(l.join(", ")).map_err(|e| e.to_string()))
                .transpose()
        };
        let mut origins = c
            .allow_origins
            .iter()
            .map(|o| CorsOrigin::parse(o))
            .collect::<Result<Vec<_>, _>>()?;
        if origins.is_empty() {
            return Err("cors without an origin".into());
        }
        if origins.contains(&CorsOrigin::Any) {
            if c.allow_credentials {
                return Err("cors: any origin with credentials".into());
            }
            origins.clear();
        }
        Ok(Self {
            origins: origins.into(),
            credentials: c.allow_credentials,
            methods: list(&c.allow_methods)?,
            headers: list(&c.allow_headers)?,
            expose: list(&c.expose_headers)?,
            max_age: HeaderValue::from(c.max_age_seconds),
        })
    }

    fn any(&self) -> bool {
        self.origins.is_empty()
    }

    /// The request's one `Origin`, if it is among those named.
    fn allowed<'h>(&self, h: &'h HeaderMap) -> Option<&'h HeaderValue> {
        let mut all = h.get_all(header::ORIGIN).iter();
        let (origin, None) = (all.next()?, all.next()) else {
            return None;
        };
        let text = origin.to_str().ok()?;
        self.origins
            .iter()
            .any(|o| o.matches(text))
            .then_some(origin)
    }

    /// The answer to a preflight; its origin headers come with
    /// [`Self::apply`], as every answer's do.
    pub(crate) fn answer(&self, h: &HeaderMap) -> Response<Body> {
        if !self.any() && self.allowed(h).is_none() {
            return status(StatusCode::FORBIDDEN);
        }
        let mut r = Response::new(crate::client::empty());
        *r.status_mut() = StatusCode::NO_CONTENT;
        r.extensions_mut().insert(Preflight);
        r
    }

    pub(crate) fn apply(&self, h: &mut HeaderMap, asked: Asked, preflight: bool) {
        for name in ANSWERS {
            h.remove(name);
        }
        if !self.any() {
            // Also without an origin or with a refused one: a shared cache
            // must not hand that answer to an allowed site.
            vary_by_origin(h);
        }
        let origin = match asked {
            _ if self.any() => HeaderValue::from_static("*"),
            Some(o) => *o,
            None => return,
        };
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        if self.credentials {
            h.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        if preflight {
            for (name, value) in [
                (header::ACCESS_CONTROL_ALLOW_METHODS, &self.methods),
                (header::ACCESS_CONTROL_ALLOW_HEADERS, &self.headers),
            ] {
                if let Some(v) = value {
                    h.insert(name, v.clone());
                }
            }
            h.insert(header::ACCESS_CONTROL_MAX_AGE, self.max_age.clone());
        } else if let Some(v) = &self.expose {
            h.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, v.clone());
        }
    }
}

/// Marks the policy's own answer to a preflight.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Preflight;

fn vary_by_origin(h: &mut HeaderMap) {
    let named = h
        .get_all(header::VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|n| matches!(n.trim(), "*") || n.trim().eq_ignore_ascii_case("origin"));
    if !named {
        h.append(header::VARY, HeaderValue::from_static("Origin"));
    }
}
